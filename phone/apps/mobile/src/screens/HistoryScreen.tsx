// History: every saved scan, with the score trend.

import React from 'react';
import { Alert, Pressable, StyleSheet, Text, View } from 'react-native';
import Svg, { Circle, Line, Polyline } from 'react-native-svg';
import { CompositeScreenProps } from '@react-navigation/native';
import { BottomTabScreenProps } from '@react-navigation/bottom-tabs';
import { NativeStackScreenProps } from '@react-navigation/native-stack';
import { Card, EmptyState, Row, SectionTitle, Screen } from '../components/ui';
import { BAND_LABEL, checkedScore, issues } from '../lib/scoring';
import { dateTime } from '../lib/format';
import { clearHistory, ScanRecord, SCAN_KINDS, scans } from '../services/ScanOrchestrator';
import { RootStackParamList, TabParamList } from '../navigation';
import { scoreColor, space, tint, type, useTheme } from '../theme';

type Props = CompositeScreenProps<BottomTabScreenProps<TabParamList, 'History'>, NativeStackScreenProps<RootStackParamList>>;

export default function HistoryScreen({ navigation }: Props): React.JSX.Element {
  const p = useTheme();
  const history = scans.use((s) => s.history);

  if (!history.length) {
    return (
      <Screen>
        <EmptyState icon="clock" title="No scans yet" message="Each scan you run is saved here on the phone, so you can see whether protection improves over time." />
      </Screen>
    );
  }

  const fullScans = history.filter((r) => r.kind === 'full_device');

  function confirmClear() {
    Alert.alert('Clear scan history?', 'This removes every saved scan from this phone.', [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Clear', style: 'destructive', onPress: clearHistory },
    ]);
  }

  return (
    <Screen>
      <SectionTitle>Score trend</SectionTitle>
      <Card>
        {/* Full scans only: a focused scan's score covers fewer areas, so it isn't comparable. */}
        {fullScans.length ? (
          <Trend records={fullScans.slice(0, 20).reverse()} />
        ) : (
          <Text style={[type.caption, { color: p.muted }]}>Run a full scan to start the trend. Focused scans are listed below but cover fewer areas.</Text>
        )}
      </Card>

      <SectionTitle
        right={
          <Pressable onPress={confirmClear} hitSlop={8}>
            <Text style={[type.caption, { color: p.error, fontWeight: '600' }]}>Clear</Text>
          </Pressable>
        }
      >
        {`${history.length} scan${history.length === 1 ? '' : 's'}`}
      </SectionTitle>
      <Card style={{ paddingVertical: space.xs }}>
        {history.map((r, i) => {
          const n = issues(r.findings).length;
          const { score, band } = checkedScore(r);
          const c = scoreColor(p, score);
          return (
            <Row
              key={r.id}
              title={`${SCAN_KINDS[r.kind].label} · ${BAND_LABEL[band]}`}
              subtitle={`${dateTime(r.at)}${n ? ` · ${n} to review` : ' · all clear'}`}
              right={
                <View style={[styles.score, { backgroundColor: tint(c, 0.14) }]}>
                  <Text style={[type.headline, type.number, { color: c }]}>{score}</Text>
                </View>
              }
              last={i === history.length - 1}
              onPress={() => navigation.navigate('ScanResult', { id: r.id })}
            />
          );
        })}
      </Card>
    </Screen>
  );
}

function Trend({ records }: { records: ScanRecord[] }) {
  const p = useTheme();
  const w = 320;
  const h = 96;
  const pad = 8;
  const x = (i: number) => (records.length === 1 ? w / 2 : pad + (i * (w - 2 * pad)) / (records.length - 1));
  const y = (s: number) => pad + ((100 - s) * (h - 2 * pad)) / 100;
  const last = records[records.length - 1];
  return (
    <View>
      <Svg width="100%" height={h} viewBox={`0 0 ${w} ${h}`} preserveAspectRatio="none">
        {[75, 50].map((g) => (
          <Line key={g} x1={0} x2={w} y1={y(g)} y2={y(g)} stroke={p.border} strokeWidth={1} strokeDasharray="4 4" />
        ))}
        <Polyline points={records.map((r, i) => `${x(i)},${y(r.overallScore)}`).join(' ')} fill="none" stroke={p.primary} strokeWidth={2} strokeLinejoin="round" />
        {records.map((r, i) => (
          <Circle key={r.id} cx={x(i)} cy={y(r.overallScore)} r={3} fill={scoreColor(p, r.overallScore)} />
        ))}
      </Svg>
      <View style={styles.trendFoot}>
        <Text style={[type.caption, { color: p.muted }]}>Last {records.length} full scan{records.length === 1 ? '' : 's'}</Text>
        <Text style={[type.caption, { color: p.muted }]}>Latest {last.overallScore}</Text>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  score: { minWidth: 44, paddingVertical: 6, borderRadius: 10, alignItems: 'center' },
  trendFoot: { flexDirection: 'row', justifyContent: 'space-between', marginTop: space.sm },
});
