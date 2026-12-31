#!/usr/bin/perl
# Registers an existing Debian or Ubuntu server with the Fleet Monitor hub and installs its agents
# over SSH. The macOS and Linux counterpart of setup-server.ps1, with the same contract: the request
# arrives as JSON on stdin, the result is printed as JSON on stdout, and failures are reported in
# the result's message.
#
#   echo '{"id":"web-01","name":"Web","sshHost":"admin@web","installWazuh":false,"existingServer":false}' |
#     perl setup-server.pl --hub-port 18080
#
# Uses only core Perl modules, so it runs on the perl that ships with macOS and Linux distributions.
use strict;
use warnings;
use Cwd qw(abs_path);
use Fcntl qw(:flock O_RDWR O_CREAT);
use File::Basename qw(dirname);
use File::Path qw(make_path);
use File::Spec;
use Getopt::Long qw(GetOptions);
use HTTP::Tiny;
use IPC::Open3 qw(open3);
use JSON::PP;
use POSIX qw(setsid);

binmode STDIN, ':raw';
binmode STDOUT, ':raw';

my $json = JSON::PP->new->utf8->canonical;
my $root = dirname(abs_path(__FILE__));
my %result = (
    id => '', registered => JSON::PP::false, alloy => 'pending', wazuh => 'skipped',
    reporting => JSON::PP::false, message => '',
);
my @ssh_options = qw(-T -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=7
    -o ServerAliveInterval=10 -o ServerAliveCountMax=3);
my ($target, $directory, $id, $metrics_port, $logs_port, $lock);

sub port_from {
    my ($value, $fallback) = @_;
    return $fallback if !defined $value || $value eq '';
    die "A configured receiver port is invalid.\n" if $value !~ /\A\d{1,5}\z/ || $value < 1 || $value > 65535;
    return 0 + $value;
}

# Runs a command on the server; optional input is piped to it. Returns { ok, output } with stderr folded in.
sub remote {
    my ($command, $input) = @_;
    my ($in, $out);
    # With no error handle, open3 folds the child's stderr into $out.
    my $pid = eval { open3($in, $out, undef, 'ssh', @ssh_options, $target, $command) };
    die "Could not run ssh. Install the OpenSSH client and retry.\n" unless $pid;
    if (defined $input) {
        local $SIG{PIPE} = 'IGNORE';
        (my $clean = $input) =~ s/\r//g;
        print {$in} $clean;
    }
    close $in;
    my $output = do { local $/; <$out> } // '';
    close $out;
    waitpid($pid, 0);
    my $ok = $? == 0;
    $output =~ s/\A\s+|\s+\z//g;
    return { ok => $ok, output => $output };
}

sub hub_get {
    my ($url, $timeout) = @_;
    my $response = HTTP::Tiny->new(timeout => $timeout)->get($url, { headers => { Accept => 'application/json' } });
    if (!$response->{success}) {
        die "Could not reach Fleet Monitor at $url. Start the hub and check its port.\n" if $response->{status} == 599;
        die "Fleet Monitor at $url returned HTTP $response->{status}.\n";
    }
    my $data = eval { $json->decode($response->{content}) };
    die "Expected Fleet Monitor JSON from $url. Check the hub port.\n" unless defined $data;
    return $data;
}

sub servers {
    my ($hub) = @_;
    my $list = hub_get("$hub/servers", 12);
    return ref $list eq 'ARRAY' ? @$list : ();
}

sub write_file {
    my ($path, $content, $mode) = @_;
    my $temporary = "$path.$$.tmp";
    open my $fh, '>:raw', $temporary or die "Could not write $temporary: $!\n";
    print {$fh} $content;
    close $fh or die "Could not write $temporary: $!\n";
    chmod $mode, $temporary;
    rename $temporary, $path or do { unlink $temporary; die "Could not write $path: $!\n" };
}

sub quiet {
    my $pid = fork // return 0;
    if (!$pid) {
        open STDOUT, '>', '/dev/null';
        open STDERR, '>', '/dev/null';
        exec(@_) or POSIX::_exit(127);
    }
    waitpid($pid, 0);
    return $? == 0;
}

sub xml { my ($text) = @_; $text =~ s/&/&amp;/g; $text =~ s/</&lt;/g; $text =~ s/>/&gt;/g; return $text }

# Keeps the relay running as a per-user service: launchd on macOS, systemd --user on Linux. The
# service restarts it if it exits and starts it again at login, so the server keeps reporting after
# the app quits, the network drops, or the computer restarts. Returns false where neither exists.
sub install_relay_service {
    my ($suffix, $command) = @_;
    my $out = File::Spec->catfile($directory, "$id-$suffix-relay.log");
    my $err = File::Spec->catfile($directory, "$id-$suffix-relay-error.log");
    if ($^O eq 'darwin') {
        my $label = "com.encshield.relay.$id-$suffix";
        my $agents = File::Spec->catdir($ENV{HOME} // die("HOME is not set.\n"), 'Library', 'LaunchAgents');
        make_path($agents) unless -d $agents;
        my $plist = File::Spec->catfile($agents, "$label.plist");
        my $arguments = join '', map { '<string>' . xml($_) . "</string>\n" } @$command;
        write_file($plist, <<"PLIST", 0644);
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
<key>Label</key><string>$label</string>
<key>ProgramArguments</key><array>
$arguments</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>10</integer>
<key>StandardOutPath</key><string>${\ xml($out)}</string>
<key>StandardErrorPath</key><string>${\ xml($err)}</string>
</dict>
</plist>
PLIST
        my $domain = "gui/$<";
        quiet('launchctl', 'bootout', "$domain/$label");
        return 1 if quiet('launchctl', 'bootstrap', $domain, $plist);
        sleep 1; # bootout can still be finishing
        quiet('launchctl', 'bootstrap', $domain, $plist) or die "Could not start the $suffix relay service ($label).\n";
        return 1;
    }
    return 0 unless quiet('systemctl', '--user', 'show-environment');
    my $config = File::Spec->catdir($ENV{XDG_CONFIG_HOME} || File::Spec->catdir($ENV{HOME} // '', '.config'), 'systemd', 'user');
    make_path($config) unless -d $config;
    my $unit = "encshield-relay-$id-$suffix.service";
    my $exec = join ' ', map { (my $a = $_) =~ s/(["\\])/\\$1/g; "\"$a\"" } @$command;
    write_file(File::Spec->catfile($config, $unit), <<"UNIT", 0644);
[Unit]
Description=EncShield relay to $target ($suffix)
After=network-online.target

[Service]
ExecStart=$exec
Restart=always
RestartSec=10
StandardOutput=append:$out
StandardError=append:$err

[Install]
WantedBy=default.target
UNIT
    quiet('systemctl', '--user', 'daemon-reload');
    quiet('systemctl', '--user', 'enable', $unit);
    quiet('systemctl', '--user', 'restart', $unit) or die "Could not start the $suffix relay service ($unit).\n";
    return 1;
}

sub ensure_relay {
    my ($probe, $wazuh) = @_;
    my $suffix = $wazuh ? 'wazuh' : 'alloy';
    my @args = ($target);
    push @args, $wazuh ? ('--wazuh-only') : ('--prometheus-port', $metrics_port, '--loki-port', $logs_port);
    # The service runs a copy kept beside the registrations, so it survives app updates and moves.
    open my $source, '<:raw', File::Spec->catfile($root, 'start-relay.sh') or die "Could not read start-relay.sh: $!\n";
    my $script = do { local $/; <$source> };
    close $source;
    my $relay = File::Spec->catfile($directory, 'start-relay.sh');
    write_file($relay, $script, 0755);
    my @command = ('/bin/sh', $relay, @args);

    # A relay already forwarding (one setup started before relays became services) is replaced too,
    # so every server ends up with a relay that restarts itself.
    if (install_relay_service($suffix, \@command)) {
        for (1 .. 8) {
            return if remote($probe)->{ok};
            sleep 2;
        }
        die "Could not establish the $suffix relay. Check the hub and SSH forwarding; the relay log is in $directory.\n";
    }
    return if remote($probe)->{ok};
    my $pid = fork;
    die "Could not start the $suffix relay: $!\n" unless defined $pid;
    if (!$pid) {
        # No service manager: detach so the relay keeps running after setup (and the app) exit.
        setsid();
        open STDIN, '<', '/dev/null';
        open STDOUT, '>>', File::Spec->catfile($directory, "$id-$suffix-relay.log");
        open STDERR, '>>', File::Spec->catfile($directory, "$id-$suffix-relay-error.log");
        exec(@command) or POSIX::_exit(127);
    }
    for (1 .. 5) {
        return if remote($probe)->{ok};
        sleep 2;
    }
    kill 'TERM', -$pid;
    die "Could not establish the $suffix relay. Check the hub and SSH forwarding.\n";
}

sub install_agent {
    my ($file, $arguments) = @_;
    open my $fh, '<:raw', File::Spec->catfile($root, $file) or die "Could not read $file: $!\n";
    my $script = do { local $/; <$fh> };
    close $fh;
    my $response = remote("tr -d '\\r' | timeout 180 sudo -n sh -s -- $arguments", $script);
    if (!$response->{ok}) {
        my @lines = split /\r?\n/, $response->{output};
        @lines = @lines[-6 .. -1] if @lines > 6;
        die join("\n", @lines) . "\nAgent setup failed on $target.\n";
    }
}

sub run {
    my $hub_port = 18080;
    GetOptions('hub-port=i' => \$hub_port) or die "Usage: $0 [--hub-port N]\n";
    die "Enter a valid Fleet Monitor port.\n" if $hub_port < 1 || $hub_port > 65535;

    my $request = eval { $json->decode(do { local $/; <STDIN> } // '') };
    die "Server setup received an invalid request.\n" unless ref $request eq 'HASH';
    die "Choose the agent installation action on macOS or Linux.\n"
        unless ($request->{action} // 'install') eq 'install';
    $id = $request->{id} // '';
    my $name = $request->{name} // '';
    $target = $request->{sshHost} // '';
    s/\A\s+|\s+\z//g for $id, $name, $target;
    die "Server ID must use lowercase letters, digits, or hyphens.\n" if $id !~ /\A[a-z0-9][a-z0-9-]{0,62}\z/;
    die "Enter a server name up to 80 characters.\n" if $name eq '' || length($name) > 80 || $name =~ /[\x00-\x1f\x7f]/;
    die "Enter an SSH destination in the form user\@server.\n"
        if $target !~ /\A[a-z0-9_][a-z0-9_.-]{0,31}\@[a-z0-9][a-z0-9.-]{0,252}\z/i;
    die "Choose whether to install Wazuh.\n" unless JSON::PP::is_bool($request->{installWazuh});
    my $install_wazuh = $request->{installWazuh} ? 1 : 0;
    my $existing_server = JSON::PP::is_bool($request->{existingServer}) && $request->{existingServer};
    $result{id} = $id;

    my $hub = "http://127.0.0.1:$hub_port/api";
    my $config = hub_get("$hub/config", 6);
    die "This hub has not enabled app-managed server registration.\n" unless $config->{enrollmentEnabled};
    die "Connect the Wazuh Manager to this hub before installing its agent.\n" if $install_wazuh && !$config->{wazuhEnabled};

    $directory = $ENV{FLEET_SETUP_DIR} || File::Spec->catdir($root, '.fleet-servers');
    $directory = File::Spec->rel2abs($directory);
    make_path($directory) unless -d $directory;
    die "Could not create the registration directory $directory.\n" unless -d $directory;
    my $item = File::Spec->catfile($directory, "host-$id.json");
    sysopen($lock, File::Spec->catfile($directory, "host-$id.lock"), O_RDWR | O_CREAT, 0600)
        or die "Could not lock the registration for $id: $!\n";
    flock($lock, LOCK_EX | LOCK_NB) or die "Setup for $id is already running.\n";

    my $previous;
    if (-e $item) {
        open my $fh, '<:raw', $item or die "Could not read $item: $!\n";
        $previous = eval { $json->decode(do { local $/; <$fh> }) };
        close $fh;
        die "This server ID is registered to a different SSH destination.\n"
            if !$previous || ($previous->{ssh_host} // '') ne $target;
    }
    my ($current) = grep { ref $_ eq 'HASH' && ($_->{id} // '') eq $id } servers($hub);
    die "This server ID already exists. Choose Set up selected server to use it.\n"
        if $current && !$previous && !$existing_server;
    die "The hub already knows this server ID at a different SSH destination.\n"
        if $current && $current->{ssh_host} && $current->{ssh_host} ne $target;

    my $preflight = remote('date -u +%s');
    my ($epoch) = $preflight->{output} =~ /(\d{9,12})\z/;
    die "Could not verify the server over SSH at $target. $preflight->{output}\n" if !$preflight->{ok} || !defined $epoch;
    remote('sudo -n true')->{ok}
        or die "Administrator access is required on $target. Ask the server administrator to authorize non-interactive sudo "
        . "for this account or choose an authorized SSH account, then retry setup.\n";
    die "The server clock differs from the hub. Synchronize it before installing the agents.\n" if abs(time - $epoch) > 60;
    $metrics_port = port_from($ENV{FLEET_PROMETHEUS_PORT}, 19090);
    $logs_port = port_from($ENV{FLEET_LOKI_PORT}, 13100);

    if (!-e $item) {
        my $record = { id => $id, name => $name, group => 'Managed servers', region => 'SSH relay', kind => 'linux', ssh_host => $target };
        my $temporary = "$item.$$.tmp";
        open my $fh, '>:raw', $temporary or die "Could not write $temporary: $!\n";
        print {$fh} $json->encode($record);
        close $fh or die "Could not write $temporary: $!\n";
        chmod 0644, $temporary; # the hub container reads it through a bind mount
        if (!rename $temporary, $item) {
            unlink $temporary;
            die "Could not register $id: $!\n";
        }
    }
    $result{registered} = JSON::PP::true;
    $result{alloy} = 'failed';
    my $installation_time = time;
    install_agent('install-alloy-agent.sh', "$id $metrics_port $logs_port");
    install_agent('install-alloy-agent.sh', "$id $metrics_port $logs_port verify");
    $result{alloy} = 'active';
    ensure_relay("curl -fsS --max-time 3 http://127.0.0.1:$metrics_port/-/ready >/dev/null && "
        . "curl -fsS --max-time 3 http://127.0.0.1:$logs_port/ready >/dev/null");
    if ($install_wazuh) {
        $result{wazuh} = 'failed';
        ensure_relay('ss -H -ltn | grep -q 127.0.0.1:1514 && ss -H -ltn | grep -q 127.0.0.1:1515', 1);
        install_agent('install-wazuh-agent.sh', "127.0.0.1 $id");
        $result{wazuh} = 'active';
    }
    for (1 .. 12) {
        my ($reading) = grep {
            ref $_ eq 'HASH' && ($_->{id} // '') eq $id && $_->{online} && ($_->{last_sample} // 0) >= $installation_time - 2
        } servers($hub);
        if ($reading) { $result{reporting} = JSON::PP::true; last }
        sleep 3;
    }
    $result{message} = $result{reporting} ? 'Alloy is reporting live samples.' : 'Agent setup finished. Waiting for the first live sample.';
}

eval { run(); 1 } or do {
    (my $message = $@ // 'Server setup failed.') =~ s/\s+\z//;
    $result{message} = $message;
};
close $lock if $lock;
print $json->encode(\%result);
