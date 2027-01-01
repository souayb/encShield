// Network: the current connection (type, addresses, DNS, signal) and how private it is.

import React, { useCallback, useEffect, useState } from 'react';
import { AppState, StyleSheet, Text, View } from 'react-native';
import { Banner, Card, Pill, SectionTitle, Screen } from '../components/ui';
import { CategoryCard } from '../components/Findings';
import { CheckFinding } from '../native/SecurityEngine';
import { probe } from '../services/ScanOrchestrator';
import { NetworkDetails, networkDetails } from '../services/probes/networkProbe';
import { issues } from '../lib/scoring';
import { space, type, useTheme } from '../theme';

const TYPE_LABEL: Record<NetworkDetails['type'], string> = {
  wifi: 'Wi-Fi',
  cellular: 'Mobile data',
  ethernet: 'Ethernet',
  vpn: 'VPN',
  other: 'Other',
  unknown: 'Unknown',
  none: 'Not connected',
};

/** Rough Wi-Fi signal quality from RSSI. */
export function signalLabel(dbm: number): string {
  if (dbm >= -55) return 'Excellent';
  if (dbm >= -67) return 'Good';
  if (dbm >= -75) return 'Fair';
  return 'Weak';
}

function speed(kbps: number): string {
  return kbps >= 1000 ? `${Math.round(kbps / 1000)} Mbps` : `${kbps} kbps`;
}

export default function NetworkScreen(): React.JSX.Element {
  const p = useTheme();
  const [findings, setFindings] = useState<CheckFinding[] | null>(null);
  const [details, setDetails] = useState<NetworkDetails | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [f, d] = await Promise.allSettled([probe('network'), networkDetails()]);
    if (f.status === 'fulfilled') setFindings(f.value);
    if (d.status === 'fulfilled') setDetails(d.value);
    const failed = [f, d].find((r) => r.status === 'rejected') as PromiseRejectedResult | undefined;
    setError(failed ? String(failed.reason?.message ?? failed.reason) : null);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    refresh();
    // Networks change while the app is in the background: read again on return.
    const sub = AppState.addEventListener('change', (s) => s === 'active' && refresh());
    return () => sub.remove();
  }, [refresh]);

  const todo = findings ? issues(findings) : [];

  const rows: [string, string][] = [];
  if (details) {
    if (details.interface) rows.push(['Interface', details.interface]);
    if (details.addresses.length) rows.push([details.addresses.length === 1 ? 'IP address' : 'IP addresses', details.addresses.join('\n')]);
    if (details.dnsServers.length) rows.push(['DNS servers', details.dnsServers.join('\n')]);
    if (details.privateDns !== undefined) rows.push(['Private DNS', details.privateDns ? details.privateDnsServer || 'On (automatic)' : 'Off']);
    if (details.wifiSignalDbm !== undefined && details.wifiSignalDbm > -127) rows.push(['Wi-Fi signal', `${signalLabel(details.wifiSignalDbm)} (${details.wifiSignalDbm} dBm)`]);
    if (details.wifiLinkMbps !== undefined && details.wifiLinkMbps > 0) rows.push(['Link speed', `${details.wifiLinkMbps} Mbps`]);
    if (details.wifiFrequencyMhz !== undefined && details.wifiFrequencyMhz > 0)
      rows.push(['Band', details.wifiFrequencyMhz >= 5900 ? '6 GHz' : details.wifiFrequencyMhz >= 4900 ? '5 GHz' : '2.4 GHz']);
    if (details.downKbps) rows.push(['Estimated speed', `↓ ${speed(details.downKbps)}${details.upKbps ? ` · ↑ ${speed(details.upKbps)}` : ''}`]);
  }

  return (
    <Screen refreshing={refreshing} onRefresh={refresh}>
      {error && <Banner tone="error" title="Couldn’t read the network" message={error} />}
      {details?.captivePortal && <Banner tone="warning" title="Sign-in required" message="This network wants you to sign in on a web page before it gives internet access." />}
      {details && !details.connected && <Banner tone="warning" title="Not connected" message="Connect to Wi-Fi or mobile data, then pull down to check again." />}

      {details && details.connected && (
        <>
          <SectionTitle>Connection</SectionTitle>
          <Card>
            <View style={styles.head}>
              <Text style={[type.title, { color: p.text }]}>{TYPE_LABEL[details.type]}</Text>
              <View style={styles.pills}>
                {details.vpn && <Pill color={p.success} label="VPN" />}
                {details.metered && <Pill color={p.warning} label="Metered" />}
                {details.lowDataMode && <Pill color={p.warning} label="Low Data" />}
                {!details.internet && <Pill color={p.error} label="No internet" />}
              </View>
            </View>
            {rows.map(([k, v]) => {
              // Lists and long values (IPv6) go under their label instead of wrapping mid-address.
              const stacked = v.includes('\n') || v.length > 22;
              return (
                <View key={k} style={[stacked ? styles.kvStacked : styles.kv, { borderTopColor: p.border }]}>
                  <Text style={[type.caption, { color: p.muted }]}>{k}</Text>
                  <Text style={[type.caption, type.number, stacked ? styles.valueStacked : styles.value, { color: p.text }]} selectable>
                    {v}
                  </Text>
                </View>
              );
            })}
          </Card>
        </>
      )}

      {findings && (
        <>
          {todo.length === 0 ? (
            <Banner tone="success" title="This connection looks fine" message="Pull down to check again after switching networks." />
          ) : (
            <Banner tone="warning" title={`${todo.length} thing${todo.length === 1 ? '' : 's'} to improve on this connection`} message={todo[0].recommendation} />
          )}
          <SectionTitle>Checks</SectionTitle>
          <CategoryCard category="network" findings={findings} />
          <Card style={{ marginTop: space.sm }}>
            <Text style={[type.caption, { color: p.muted, lineHeight: 19 }]}>
              Public Wi-Fi lets others on the same network see which sites you visit unless DNS is encrypted or a VPN is on. Phones don’t let apps read the
              Wi-Fi name or encryption type without location access, so they aren’t shown here.
            </Text>
          </Card>
        </>
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  head: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', gap: space.sm },
  pills: { flexDirection: 'row', gap: space.xs, flexWrap: 'wrap', justifyContent: 'flex-end', flexShrink: 1 },
  kv: { flexDirection: 'row', justifyContent: 'space-between', gap: space.md, paddingTop: space.sm, marginTop: space.sm, borderTopWidth: StyleSheet.hairlineWidth },
  kvStacked: { paddingTop: space.sm, marginTop: space.sm, borderTopWidth: StyleSheet.hairlineWidth },
  value: { flexShrink: 1, textAlign: 'right' },
  valueStacked: { marginTop: 2, lineHeight: 19 },
});
