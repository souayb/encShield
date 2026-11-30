// Admin Access: who has administrator-level access to this phone, which privileged modes are
// on, and a timeline of when that changed.

import React, { useCallback, useMemo, useRef, useState } from 'react';
import { Platform, Pressable, StyleSheet, Text, View } from 'react-native';
import { useFocusEffect } from '@react-navigation/native';
import { Banner, Button, Card, Chip, EmptyState, IconBadge, Pill, Row, SectionTitle, Screen, SeverityBadge, Stat } from '../components/ui';
import Icon, { IconName } from '../components/Icon';
import { HolderKind, openSettings, PrivilegeFlag, PrivilegeHolder, SettingsTarget } from '../native/AdminProbe';
import { admin, AdminEvent, checkAdmin, concerns, Concern, flagRisky, HOLDER_INFO, holderSeverity, markAdminSeen } from '../lib/adminWatch';
import { ago, dateOnly, dayLabel, time } from '../lib/format';
import { severityColor, space, tint, type, useTheme } from '../theme';

const KIND_ORDER: HolderKind[] = ['device_owner', 'profile_owner', 'mdm', 'device_admin', 'accessibility', 'notification_listener'];
const KIND_ICON: Record<HolderKind, IconName> = {
  device_owner: 'building',
  profile_owner: 'building',
  mdm: 'building',
  device_admin: 'key',
  accessibility: 'accessibility',
  notification_listener: 'bell',
};
const FLAG_ICON: Record<string, IconName> = {
  root: 'terminal',
  jailbreak: 'unlock',
  code_injection: 'bug',
  debugger_attached: 'bug',
  usb_debugging: 'cpu',
  wireless_debugging: 'wifi',
  developer_options: 'settings',
  proxy: 'globe',
  passcode_set: 'lock',
};
const SETTINGS_FOR: Partial<Record<HolderKind, SettingsTarget>> = {
  device_admin: 'device_admin',
  device_owner: 'device_admin',
  profile_owner: 'device_admin',
  accessibility: 'accessibility',
  notification_listener: 'notification_listener',
};

type Filter = 'all' | 'changes' | 'important';
const DAY = 86_400_000;

export default function AdminAccessScreen(): React.JSX.Element {
  const p = useTheme();
  const { snapshot, events, checking, error, loaded } = admin.use((s) => s);
  const [filter, setFilter] = useState<Filter>('all');
  const [showSystem, setShowSystem] = useState(false);
  // What counted as "new" when the page opened, so highlights survive marking everything seen.
  const seenAtOpen = useRef(admin.get().seenUntil);

  useFocusEffect(
    useCallback(() => {
      seenAtOpen.current = admin.get().seenUntil;
      checkAdmin().then(markAdminSeen);
      return markAdminSeen;
    }, []),
  );

  const list = useMemo(() => concerns(snapshot), [snapshot]);
  const changes = events.filter((e) => e.kind !== 'baseline');
  const week = changes.filter((e) => Date.now() - e.at < 7 * DAY);
  const shown = events.filter((e) => (filter === 'all' ? true : filter === 'changes' ? e.kind !== 'baseline' : ['critical', 'high', 'medium'].includes(e.severity)));

  if (!snapshot) {
    return (
      <Screen refreshing={checking} onRefresh={checkAdmin}>
        {error ? (
          <EmptyState icon="key" title="Admin access can’t be read" message={error} action={<Button label="Try again" icon="refresh" onPress={checkAdmin} busy={checking} />} />
        ) : (
          <EmptyState icon="key" title={loaded ? 'Checking admin access…' : 'Loading…'} message="Looking at which apps have administrator-level access to this phone." />
        )}
      </Screen>
    );
  }

  const worst = list[0]?.severity;
  const statusColor = !worst ? p.success : severityColor(p, worst);
  const thirdParty = snapshot.holders.filter((h) => !h.system);
  const system = snapshot.holders.filter((h) => h.system);
  const holders = showSystem ? snapshot.holders : thirdParty;

  return (
    <Screen refreshing={checking} onRefresh={checkAdmin}>
      <Card style={styles.hero}>
        <IconBadge name={worst ? 'shieldAlert' : 'shield'} color={statusColor} size={52} />
        <View style={{ flex: 1 }}>
          <Text style={[type.title, { color: p.text }]}>{worst ? `${list.length} thing${list.length === 1 ? '' : 's'} worth a look` : 'No unexpected access'}</Text>
          <Text style={[type.caption, { color: p.muted, marginTop: 4, lineHeight: 18 }]}>
            Checked {ago(snapshot.takenAt)}
            {Platform.OS === 'android' ? ' · watching settings live' : ''}
          </Text>
        </View>
      </Card>

      <View style={styles.stats}>
        <Stat icon="key" label="with elevated access" value={snapshot.holders.length} color={thirdParty.length ? p.warning : undefined} />
        <Stat icon="refresh" label="changes in 7 days" value={week.length} color={week.some((e) => e.severity !== 'info') ? p.warning : undefined} />
        <Stat icon="clock" label="last change" value={changes[0] ? shortAgo(changes[0].at) : '–'} />
      </View>

      {error && <Banner tone="warning" title="The last check failed" message={error} />}

      {list.length > 0 && (
        <>
          <SectionTitle>Worth a look</SectionTitle>
          <Card style={{ paddingVertical: space.xs }}>
            {list.map((c, i) => (
              <ConcernRow key={c.key} concern={c} last={i === list.length - 1} />
            ))}
          </Card>
        </>
      )}

      <SectionTitle
        right={
          system.length > 0 ? (
            <Pressable onPress={() => setShowSystem((s) => !s)} hitSlop={8}>
              <Text style={[type.caption, { color: p.primary, fontWeight: '600' }]}>{showSystem ? 'Hide system' : `Show ${system.length} system`}</Text>
            </Pressable>
          ) : undefined
        }
      >
        Who has elevated access
      </SectionTitle>
      {holders.length === 0 ? (
        <Card>
          <Text style={[type.caption, { color: p.muted, lineHeight: 19 }]}>
            {snapshot.platform === 'ios'
              ? 'iOS doesn’t let apps see which other apps have special access. Device management is shown here when this phone is managed.'
              : system.length
              ? `Only system components (${system.length}) have elevated access.`
              : 'No app has device administrator, accessibility or notification access.'}
          </Text>
        </Card>
      ) : (
        KIND_ORDER.map((kind) => {
          const group = holders.filter((h) => h.kind === kind);
          if (!group.length) return null;
          return (
            <Card key={kind} style={{ paddingVertical: space.xs }}>
              <View style={styles.groupHead}>
                <Icon name={KIND_ICON[kind]} size={16} color={p.muted} />
                <Text style={[type.caption, { color: p.text, fontWeight: '600', flex: 1 }]}>{HOLDER_INFO[kind].plural}</Text>
                {SETTINGS_FOR[kind] && Platform.OS === 'android' && (
                  <Pressable onPress={() => openSettings(SETTINGS_FOR[kind]!)} hitSlop={8}>
                    <Text style={[type.caption, { color: p.primary, fontWeight: '600' }]}>Manage</Text>
                  </Pressable>
                )}
              </View>
              <Text style={[type.caption, { color: p.muted, marginBottom: space.xs, lineHeight: 18 }]}>{HOLDER_INFO[kind].power}</Text>
              {group.map((h, i) => (
                <HolderRow key={h.id} holder={h} last={i === group.length - 1} />
              ))}
            </Card>
          );
        })
      )}

      <SectionTitle>Privileged modes</SectionTitle>
      <Card style={{ paddingVertical: space.xs }}>
        {snapshot.flags.map((f, i) => (
          <FlagRow key={f.key} flag={f} last={i === snapshot.flags.length - 1} />
        ))}
      </Card>

      <SectionTitle>Timeline</SectionTitle>
      <View style={styles.chips}>
        <Chip label="All" active={filter === 'all'} onPress={() => setFilter('all')} />
        <Chip label="Changes" count={changes.length} active={filter === 'changes'} onPress={() => setFilter('changes')} />
        <Chip label="Important" active={filter === 'important'} onPress={() => setFilter('important')} />
      </View>
      {shown.length === 0 ? (
        <Card>
          <Text style={[type.caption, { color: p.muted }]}>No changes recorded yet. They appear here as soon as access changes.</Text>
        </Card>
      ) : (
        <Timeline events={shown} seenUntil={seenAtOpen.current} />
      )}

      <Banner
        tone="info"
        title="How times are known"
        message={
          snapshot.platform === 'android'
            ? 'Android keeps no log of who was given admin access. This app records changes itself: settings it watches (accessibility, notification access, debugging) are timed to the second while the app is open; anything else is placed between two checks. Install and update times come from Android.'
            : 'iOS keeps no log an app can read. This app compares checks taken whenever it opens, so a change is placed between two checks.'
        }
      />
    </Screen>
  );
}

function shortAgo(ms: number): string {
  const m = Math.round((Date.now() - ms) / 60_000);
  if (m < 60) return `${Math.max(1, m)}m`;
  if (m < 1440) return `${Math.round(m / 60)}h`;
  return `${Math.round(m / 1440)}d`;
}

function ConcernRow({ concern, last }: { concern: Concern; last: boolean }) {
  const p = useTheme();
  const target = concern.holder ? SETTINGS_FOR[concern.holder.kind] : concern.flag && ['usb_debugging', 'wireless_debugging', 'developer_options'].includes(concern.flag.key) ? 'developer' : undefined;
  return (
    <Row
      icon={concern.holder ? KIND_ICON[concern.holder.kind] : FLAG_ICON[concern.flag!.key] ?? 'alert'}
      iconColor={severityColor(p, concern.severity)}
      title={concern.title}
      subtitle={concern.detail}
      right={<SeverityBadge severity={concern.severity} />}
      onPress={Platform.OS === 'android' && target ? () => openSettings(target as SettingsTarget, concern.holder?.package) : undefined}
      last={last}
    />
  );
}

function HolderRow({ holder, last }: { holder: PrivilegeHolder; last: boolean }) {
  const p = useTheme();
  const sev = holderSeverity(holder);
  const dates = [holder.installedAt && `installed ${dateOnly(holder.installedAt)}`, holder.updatedAt && holder.updatedAt !== holder.installedAt && `updated ${dateOnly(holder.updatedAt)}`]
    .filter(Boolean)
    .join(' · ');
  return (
    <Row
      title={holder.label}
      subtitle={[holder.package !== holder.label ? holder.package : '', dates].filter(Boolean).join('\n')}
      right={holder.system ? <Pill color={p.muted} label="System" /> : <SeverityBadge severity={sev} label="Third-party" />}
      onPress={Platform.OS === 'android' && holder.package ? () => openSettings('app', holder.package) : undefined}
      last={last}
    />
  );
}

function FlagRow({ flag, last }: { flag: PrivilegeFlag; last: boolean }) {
  const p = useTheme();
  const risky = flagRisky(flag);
  return (
    <Row
      icon={FLAG_ICON[flag.key] ?? 'settings'}
      iconColor={risky ? p.warning : p.muted}
      title={flag.label}
      subtitle={flag.detail}
      right={<Pill color={risky ? p.warning : flag.on ? p.success : p.muted} label={flag.on ? 'On' : 'Off'} />}
      last={last}
    />
  );
}

function Timeline({ events, seenUntil }: { events: AdminEvent[]; seenUntil: number }) {
  const p = useTheme();
  const days: { label: string; items: AdminEvent[] }[] = [];
  for (const e of events.slice(0, 150)) {
    const label = dayLabel(e.at);
    if (days[days.length - 1]?.label !== label) days.push({ label, items: [] });
    days[days.length - 1].items.push(e);
  }
  return (
    <>
      {days.map((d) => (
        <View key={d.label} style={{ gap: space.sm }}>
          <Text style={[type.caption, { color: p.muted, fontWeight: '600', marginTop: space.sm, marginLeft: space.xs }]}>{d.label}</Text>
          <Card style={{ paddingVertical: space.xs }}>
            {d.items.map((e, i) => {
              const c = e.kind === 'baseline' ? p.primary : severityColor(p, e.severity);
              const isNew = e.kind !== 'baseline' && e.at > seenUntil;
              return (
                <View key={e.id} style={[styles.event, i < d.items.length - 1 && { borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: p.border }]}>
                  <View style={[styles.dot, { backgroundColor: tint(c, 0.18) }]}>
                    <View style={[styles.dotInner, { backgroundColor: c }]} />
                  </View>
                  <View style={{ flex: 1 }}>
                    <View style={styles.eventHead}>
                      <Text style={[type.caption, type.number, { color: p.muted, fontWeight: '600' }]}>
                        {e.exact || !e.since ? time(e.at) : `between ${sameDay(e.since, e.at) ? time(e.since) : `${dateOnly(e.since)} ${time(e.since)}`} and ${time(e.at)}`}
                      </Text>
                      {isNew && <Pill color={p.warning} label="New" />}
                    </View>
                    <Text style={[type.body, { color: p.text, fontWeight: '500', marginTop: 2 }]}>{e.title}</Text>
                    <Text style={[type.caption, { color: p.muted, marginTop: 2, lineHeight: 18 }]}>{e.detail}</Text>
                    {!!e.package && e.package !== e.title && <Text style={[type.caption, { color: p.faint, marginTop: 2 }]}>{e.package}</Text>}
                  </View>
                </View>
              );
            })}
          </Card>
        </View>
      ))}
    </>
  );
}

const sameDay = (a: number, b: number) => new Date(a).toDateString() === new Date(b).toDateString();

const styles = StyleSheet.create({
  hero: { flexDirection: 'row', alignItems: 'center', gap: space.lg },
  stats: { flexDirection: 'row', gap: space.md },
  groupHead: { flexDirection: 'row', alignItems: 'center', gap: space.sm, paddingTop: space.md, paddingBottom: space.xs },
  chips: { flexDirection: 'row', gap: space.sm },
  event: { flexDirection: 'row', gap: space.md, paddingVertical: space.md },
  eventHead: { flexDirection: 'row', alignItems: 'center', gap: space.sm },
  dot: { width: 18, height: 18, borderRadius: 9, alignItems: 'center', justifyContent: 'center', marginTop: 1 },
  dotInner: { width: 8, height: 8, borderRadius: 4 },
});
