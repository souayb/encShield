// Overview: the security score, what to fix first, and the admin access status at a glance.

import React from 'react';
import { Alert, Platform, StyleSheet, Text, View } from 'react-native';
import { CompositeScreenProps } from '@react-navigation/native';
import { BottomTabScreenProps } from '@react-navigation/bottom-tabs';
import { NativeStackScreenProps } from '@react-navigation/native-stack';
import { Banner, Button, Card, Meter, Row, ScoreRing, SectionTitle, Screen, SeverityBadge } from '../components/ui';
import { CATEGORY_INFO } from '../components/Findings';
import { BAND_LABEL, CATEGORIES, categoryKey, issues } from '../lib/scoring';
import { admin, concerns, HOLDER_INFO } from '../lib/adminWatch';
import { ago } from '../lib/format';
import { runScan, SCAN_KINDS, scans } from '../services/ScanOrchestrator';
import { RootStackParamList, TabParamList } from '../navigation';
import { scoreColor, severityColor, space, type, useTheme } from '../theme';

type Props = CompositeScreenProps<BottomTabScreenProps<TabParamList, 'Overview'>, NativeStackScreenProps<RootStackParamList>>;

export default function DashboardScreen({ navigation }: Props): React.JSX.Element {
  const p = useTheme();
  const history = scans.use((s) => s.history);
  const running = scans.use((s) => s.running);
  const snapshot = admin.use((s) => s.snapshot);
  const events = admin.use((s) => s.events);

  // The score comes from the latest scan that covered every category, else the latest one.
  const latest = history.find((r) => r.categories.length === CATEGORIES.length) ?? history[0];
  const todo = latest ? issues(latest.findings) : [];
  const adminConcerns = concerns(snapshot);
  const lastChange = events.find((e) => e.kind !== 'baseline');

  async function scanNow() {
    try {
      const record = await runScan('full_device');
      navigation.navigate('ScanResult', { id: record.id });
    } catch (e) {
      Alert.alert('Scan failed', e instanceof Error ? e.message : String(e));
    }
  }

  return (
    <Screen>
      <Card style={styles.hero}>
        <ScoreRing score={latest?.overallScore ?? null} color={scoreColor(p, latest?.overallScore ?? null)} label="of 100" />
        <View style={styles.heroText}>
          <Text style={[type.overline, { color: p.muted }]}>Security score</Text>
          <Text style={[type.title, { color: p.text, marginTop: 2 }]}>{latest ? BAND_LABEL[latest.scoreBand] : 'Not scanned yet'}</Text>
          <Text style={[type.caption, { color: p.muted, marginTop: 4, lineHeight: 18 }]}>
            {latest ? `${SCAN_KINDS[latest.kind].label} · ${ago(latest.at)}` : 'Run a scan to check this phone’s protection, network, apps and privacy.'}
          </Text>
        </View>
      </Card>
      <Button label={running ? 'Scanning…' : latest ? 'Scan again' : 'Run full scan'} icon="scan" busy={running !== null} onPress={scanNow} />

      {latest && (
        <>
          <SectionTitle>By area</SectionTitle>
          <Card style={{ paddingVertical: space.sm }}>
            {CATEGORIES.map((c, i) => {
              const s = latest.categories.includes(c) ? latest.categoryScores[categoryKey(c)] : undefined;
              return (
                <Row
                  key={c}
                  icon={CATEGORY_INFO[c].icon}
                  title={CATEGORY_INFO[c].label}
                  last={i === CATEGORIES.length - 1}
                  onPress={() => navigation.navigate('ScanResult', { id: latest.id })}
                  right={
                    s === undefined ? (
                      <Text style={[type.caption, { color: p.faint }]}>Not checked</Text>
                    ) : (
                      <View style={styles.meterWrap}>
                        <Meter value={s} color={scoreColor(p, s)} />
                        <Text style={[type.caption, type.number, { color: p.text, width: 26, textAlign: 'right', fontWeight: '600' }]}>{s}</Text>
                      </View>
                    )
                  }
                />
              );
            })}
          </Card>

          <SectionTitle>Fix first</SectionTitle>
          {todo.length === 0 ? (
            <Banner tone="success" title="Nothing to fix" message="Every check in the last scan passed." />
          ) : (
            <Card style={{ paddingVertical: space.sm }}>
              {todo.slice(0, 3).map((f, i, arr) => (
                <Row
                  key={f.id}
                  icon={CATEGORY_INFO[f.category].icon}
                  iconColor={severityColor(p, f.severity)}
                  title={f.title}
                  subtitle={f.recommendation || f.detail}
                  right={<SeverityBadge severity={f.severity} />}
                  last={i === arr.length - 1}
                  onPress={() => navigation.navigate('ScanResult', { id: latest.id })}
                />
              ))}
            </Card>
          )}
        </>
      )}

      <SectionTitle>Admin access</SectionTitle>
      <Card style={{ paddingVertical: space.sm }} onPress={() => navigation.navigate('Admin')}>
        <Row
          icon="key"
          iconColor={adminConcerns.length ? severityColor(p, adminConcerns[0].severity) : p.success}
          title={
            !snapshot
              ? 'Checking…'
              : adminConcerns.length
              ? `${adminConcerns.length} thing${adminConcerns.length === 1 ? '' : 's'} worth a look`
              : 'No unexpected admin access'
          }
          subtitle={
            snapshot
              ? `${snapshot.holders.length} with elevated access${snapshot.holders.length ? ` (${summarizeKinds(snapshot.holders.map((h) => h.kind))})` : ''}` +
                (lastChange ? ` · last change ${ago(lastChange.at)}` : '')
              : undefined
          }
          last
        />
      </Card>

      <SectionTitle>This phone</SectionTitle>
      <Card style={{ paddingVertical: space.sm }}>
        <Row icon="phone" title="Device" subtitle="Model, system, storage and protection" onPress={() => navigation.navigate('Device')} />
        <Row icon="wifi" title="Network" subtitle="Connection, addresses, VPN and encrypted DNS" onPress={() => navigation.navigate('Network')} />
        <Row icon="disk" title="Storage & cleanup" subtitle="Free space, caches and apps you don’t use" onPress={() => navigation.navigate('Storage')} />
        <Row
          icon="apps"
          title="Apps"
          subtitle={Platform.OS === 'android' ? 'Installed apps by size and use; uninstall' : 'How iOS manages installed apps'}
          onPress={() => navigation.navigate('Apps')}
          last
        />
      </Card>
    </Screen>
  );
}

function summarizeKinds(kinds: (keyof typeof HOLDER_INFO)[]): string {
  const counts = new Map<string, number>();
  for (const k of kinds) counts.set(HOLDER_INFO[k].plural.toLowerCase(), (counts.get(HOLDER_INFO[k].plural.toLowerCase()) ?? 0) + 1);
  return [...counts].map(([k, n]) => `${n} ${k}`).join(', ');
}

const styles = StyleSheet.create({
  hero: { flexDirection: 'row', alignItems: 'center', gap: space.lg },
  heroText: { flex: 1 },
  meterWrap: { flexDirection: 'row', alignItems: 'center', gap: space.sm, width: 120 },
});
