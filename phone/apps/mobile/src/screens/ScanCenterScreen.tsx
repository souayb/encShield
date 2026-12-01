// Scan: pick what to check. Results open on their own page and are kept in History.

import React from 'react';
import { ActivityIndicator, Alert, StyleSheet, Text, View } from 'react-native';
import { CompositeScreenProps } from '@react-navigation/native';
import { BottomTabScreenProps } from '@react-navigation/bottom-tabs';
import { NativeStackScreenProps } from '@react-navigation/native-stack';
import { Card, IconBadge, Screen, SectionTitle } from '../components/ui';
import Icon, { IconName } from '../components/Icon';
import { runScan, ScanKind, SCAN_KINDS, scans } from '../services/ScanOrchestrator';
import { ago } from '../lib/format';
import { checkedScore } from '../lib/scoring';
import { RootStackParamList, TabParamList } from '../navigation';
import { space, type, useTheme } from '../theme';

type Props = CompositeScreenProps<BottomTabScreenProps<TabParamList, 'Scan'>, NativeStackScreenProps<RootStackParamList>>;

const ORDER: { kind: ScanKind; icon: IconName }[] = [
  { kind: 'quick', icon: 'zap' },
  { kind: 'config_review', icon: 'settings' },
  { kind: 'network', icon: 'wifi' },
  { kind: 'privacy', icon: 'eye' },
];

export default function ScanCenterScreen({ navigation }: Props): React.JSX.Element {
  const p = useTheme();
  const running = scans.use((s) => s.running);
  const history = scans.use((s) => s.history);

  async function start(kind: ScanKind) {
    try {
      const record = await runScan(kind);
      navigation.navigate('ScanResult', { id: record.id });
    } catch (err) {
      Alert.alert('Scan failed', err instanceof Error ? err.message : 'Unknown error');
    }
  }

  const lastOf = (kind: ScanKind) => history.find((r) => r.kind === kind);
  const full = lastOf('full_device');

  return (
    <Screen>
      <Card style={[styles.featured, { backgroundColor: p.primary, borderColor: p.primary }]} onPress={running ? undefined : () => start('full_device')}>
        <View style={styles.featuredHead}>
          <Icon name="shield" size={28} color={p.onPrimary} />
          {running === 'full_device' && <ActivityIndicator color={p.onPrimary} />}
        </View>
        <Text style={[type.title, { color: p.onPrimary, marginTop: space.md }]}>{running === 'full_device' ? 'Scanning…' : SCAN_KINDS.full_device.label}</Text>
        <Text style={[type.caption, { color: p.onPrimary, opacity: 0.85, marginTop: 4, lineHeight: 18 }]}>{SCAN_KINDS.full_device.description}</Text>
        <Text style={[type.caption, { color: p.onPrimary, opacity: 0.7, marginTop: space.md }]}>
          {full ? `Last run ${ago(full.at)} · score ${checkedScore(full).score}` : 'Recommended first'}
        </Text>
      </Card>

      <SectionTitle>Focused scans</SectionTitle>
      <View style={styles.grid}>
        {ORDER.map(({ kind, icon }) => {
          const last = lastOf(kind);
          const busy = running === kind;
          return (
            <Card key={kind} style={[styles.tile, running && !busy ? { opacity: 0.5 } : null]} onPress={running ? undefined : () => start(kind)}>
              <View style={styles.featuredHead}>
                <IconBadge name={icon} color={p.primary} />
                {busy && <ActivityIndicator color={p.primary} />}
              </View>
              <Text style={[type.headline, { color: p.text, marginTop: space.md }]}>{SCAN_KINDS[kind].label}</Text>
              <Text style={[type.caption, { color: p.muted, marginTop: 4, lineHeight: 18 }]} numberOfLines={3}>
                {SCAN_KINDS[kind].description}
              </Text>
              <Text style={[type.caption, { color: p.faint, marginTop: space.sm }]}>{last ? `${ago(last.at)} · score ${checkedScore(last).score}` : 'Never run'}</Text>
            </Card>
          );
        })}
      </View>

      <Text style={[type.caption, { color: p.faint, textAlign: 'center', marginTop: space.md, lineHeight: 18 }]}>
        Scans run on this phone. Nothing is uploaded.
      </Text>
    </Screen>
  );
}

const styles = StyleSheet.create({
  featured: { padding: space.xl },
  featuredHead: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'center' },
  grid: { flexDirection: 'row', flexWrap: 'wrap', gap: space.md },
  tile: { width: '47.9%', padding: space.lg, minHeight: 170 },
});
