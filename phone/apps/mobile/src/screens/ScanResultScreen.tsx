// One scan's result: the score, what to fix, and every check by area.

import React from 'react';
import { StyleSheet, Text, View } from 'react-native';
import { Banner, Card, Row, ScoreRing, SectionTitle, Screen, SeverityBadge } from '../components/ui';
import { CategoryCard, CATEGORY_INFO } from '../components/Findings';
import { BAND_LABEL, CATEGORIES, categoryKey, checkedScore, issues } from '../lib/scoring';
import { dateTime } from '../lib/format';
import { SCAN_KINDS, scans } from '../services/ScanOrchestrator';
import { RootProps } from '../navigation';
import { scoreColor, severityColor, space, type, useTheme } from '../theme';

export default function ScanResultScreen({ route }: RootProps<'ScanResult'>): React.JSX.Element {
  const p = useTheme();
  const record = scans.use((s) => s.history.find((r) => r.id === route.params.id));
  if (!record) {
    return (
      <Screen>
        <Banner tone="info" title="This scan is no longer in history" />
      </Screen>
    );
  }
  const todo = issues(record.findings);
  const { score, band } = checkedScore(record);
  const partial = record.categories.length < CATEGORIES.length;
  const passed = record.findings.filter((f) => f.passed).length;

  return (
    <Screen>
      <Card style={styles.hero}>
        <ScoreRing score={score} color={scoreColor(p, score)} label={BAND_LABEL[band]} size={150} />
        <Text style={[type.headline, { color: p.text, marginTop: space.md }]}>{SCAN_KINDS[record.kind].label}</Text>
        <Text style={[type.caption, { color: p.muted, marginTop: 2 }]}>
          {dateTime(record.at)} · {(record.durationMs / 1000).toFixed(1)} s
        </Text>
        {partial && (
          <Text style={[type.caption, { color: p.faint, marginTop: 2 }]}>
            Score of {record.categories.map((c) => CATEGORY_INFO[c].label.toLowerCase()).join(' and ')} only
          </Text>
        )}
        <View style={styles.counts}>
          <Count value={record.findings.length} label="checks" />
          <Count value={passed} label="passed" color={p.success} />
          <Count value={todo.length} label="to review" color={todo.length ? p.warning : undefined} />
        </View>
      </Card>

      {record.errors.map((e) => (
        <Banner key={e.category} tone="warning" title={`${CATEGORY_INFO[e.category].label} couldn’t be checked`} message={e.message} />
      ))}

      {todo.length > 0 && (
        <>
          <SectionTitle>Fix first</SectionTitle>
          <Card style={{ paddingVertical: space.sm }}>
            {todo.map((f, i) => (
              <Row
                key={f.id}
                icon={CATEGORY_INFO[f.category].icon}
                iconColor={severityColor(p, f.severity)}
                title={f.title}
                subtitle={f.recommendation || f.detail}
                right={<SeverityBadge severity={f.severity} />}
                last={i === todo.length - 1}
              />
            ))}
          </Card>
        </>
      )}

      <SectionTitle>All checks</SectionTitle>
      {record.categories.map((c) => {
        const list = record.findings.filter((f) => f.category === c);
        if (!list.length) return null;
        return <CategoryCard key={c} category={c} findings={list} score={record.categoryScores[categoryKey(c)]} />;
      })}

      <Text style={[type.caption, { color: p.faint, textAlign: 'center', marginTop: space.sm, lineHeight: 18 }]}>
        {record.scoredBy === 'native' ? 'Scored by the security engine' : 'Scored on this phone with the security engine’s rules'} · ruleset {record.rulesetVersion}
      </Text>
    </Screen>
  );
}

function Count({ value, label, color }: { value: number; label: string; color?: string }) {
  const p = useTheme();
  return (
    <View style={{ alignItems: 'center', flex: 1 }}>
      <Text style={[type.title, type.number, { color: color ?? p.text }]}>{value}</Text>
      <Text style={[type.caption, { color: p.muted }]}>{label}</Text>
    </View>
  );
}

const styles = StyleSheet.create({
  hero: { alignItems: 'center', paddingVertical: space.xl },
  counts: { flexDirection: 'row', alignSelf: 'stretch', marginTop: space.lg },
});
