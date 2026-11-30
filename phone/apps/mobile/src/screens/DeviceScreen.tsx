// Device: what this phone is, how full it is, and how well it's protected.

import React, { useCallback, useEffect, useState } from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { Banner, Card, Meter, SectionTitle, Screen } from '../components/ui';
import { CategoryCard } from '../components/Findings';
import { CheckFinding } from '../native/SecurityEngine';
import { DeviceInfo, deviceInfo } from '../services/probes/deviceProbe';
import { probe } from '../services/ScanOrchestrator';
import { bytes, duration } from '../lib/format';
import { space, type, useTheme } from '../theme';

export default function DeviceScreen(): React.JSX.Element {
  const p = useTheme();
  const [info, setInfo] = useState<DeviceInfo | null>(null);
  const [findings, setFindings] = useState<CheckFinding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [i, f] = await Promise.allSettled([deviceInfo(), probe('device')]);
    if (i.status === 'fulfilled') setInfo(i.value);
    if (f.status === 'fulfilled') setFindings(f.value);
    const failed = [i, f].find((r) => r.status === 'rejected') as PromiseRejectedResult | undefined;
    setError(failed ? String(failed.reason?.message ?? failed.reason) : null);
    setRefreshing(false);
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const used = info ? info.storageTotal - info.storageFree : 0;
  const usedPct = info && info.storageTotal ? (used / info.storageTotal) * 100 : 0;

  return (
    <Screen refreshing={refreshing} onRefresh={refresh}>
      {error && <Banner tone="warning" title="Some details aren’t available" message={error} />}
      {info && (
        <>
          <Card>
            <Text style={[type.overline, { color: p.muted }]}>{info.manufacturer}</Text>
            <Text style={[type.title, { color: p.text, marginTop: 2 }]}>{info.model}</Text>
            <Text style={[type.caption, { color: p.muted, marginTop: 4 }]}>
              {info.osName} {info.osVersion}
              {info.securityPatch ? ` · security patch ${info.securityPatch}` : ''}
            </Text>
          </Card>

          <SectionTitle>Storage</SectionTitle>
          <Card>
            <View style={styles.between}>
              <Text style={[type.headline, { color: p.text }]}>{bytes(used)} used</Text>
              <Text style={[type.caption, { color: p.muted }]}>of {bytes(info.storageTotal)}</Text>
            </View>
            <View style={{ flexDirection: 'row', marginTop: space.md }}>
              <Meter value={usedPct} color={usedPct > 90 ? p.error : usedPct > 75 ? p.warning : p.primary} />
            </View>
            <Text style={[type.caption, { color: p.muted, marginTop: space.sm }]}>{bytes(info.storageFree)} free</Text>
          </Card>

          <View style={styles.pair}>
            <Card style={{ flex: 1 }}>
              <Text style={[type.caption, { color: p.muted }]}>Memory</Text>
              <Text style={[type.headline, type.number, { color: p.text, marginTop: 4 }]}>{bytes(info.memoryTotal)}</Text>
              {info.memoryFree !== undefined && <Text style={[type.caption, { color: p.muted, marginTop: 2 }]}>{bytes(info.memoryFree)} available</Text>}
            </Card>
            <Card style={{ flex: 1 }}>
              <Text style={[type.caption, { color: p.muted }]}>Last restart</Text>
              <Text style={[type.headline, type.number, { color: p.text, marginTop: 4 }]}>{duration(info.uptimeMs)} ago</Text>
              <Text style={[type.caption, { color: p.muted, marginTop: 2 }]}>Restarts apply updates</Text>
            </Card>
          </View>
        </>
      )}

      {findings && (
        <>
          <SectionTitle>Protection</SectionTitle>
          <CategoryCard category="device" findings={findings} />
        </>
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  between: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline' },
  pair: { flexDirection: 'row', gap: space.md },
});
