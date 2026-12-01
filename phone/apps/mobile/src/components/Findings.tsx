// Check results as expandable rows: the title and verdict, then what was found and what to do.

import React, { useState } from 'react';
import { Pressable, StyleSheet, Text, View } from 'react-native';
import type { Category, CheckFinding } from '../native/SecurityEngine';
import { severityColor, space, type, useTheme } from '../theme';
import Icon, { IconName } from './Icon';
import { Card, IconBadge, SeverityBadge } from './ui';

export const CATEGORY_INFO: Record<Category, { label: string; icon: IconName }> = {
  device: { label: 'Device', icon: 'phone' },
  network: { label: 'Network', icon: 'wifi' },
  apps: { label: 'Apps', icon: 'apps' },
  privacy: { label: 'Privacy', icon: 'eye' },
};

export function FindingRow({ finding, last }: { finding: CheckFinding; last?: boolean }) {
  const p = useTheme();
  const [open, setOpen] = useState(false);
  const failed = !finding.passed && finding.severity !== 'info';
  const color = failed ? severityColor(p, finding.severity) : finding.passed ? p.success : p.muted;
  return (
    <Pressable onPress={() => setOpen((o) => !o)} style={[styles.row, !last && { borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: p.border }]}>
      <View style={styles.head}>
        <Icon name={failed ? 'alert' : finding.passed ? 'checkCircle' : 'info'} size={18} color={color} />
        <Text style={[type.body, { color: p.text, flex: 1, fontWeight: '500' }]}>{finding.title}</Text>
        {failed && <SeverityBadge severity={finding.severity} />}
        <Icon name={open ? 'chevronDown' : 'chevron'} size={14} color={p.faint} />
      </View>
      {open && (
        <View style={styles.body}>
          <Text style={[type.caption, { color: p.muted, lineHeight: 19 }]}>{finding.detail}</Text>
          {!!finding.recommendation && (
            <View style={[styles.tip, { backgroundColor: p.elevated }]}>
              <Text style={[type.caption, { color: p.text, lineHeight: 19 }]}>{finding.recommendation}</Text>
            </View>
          )}
        </View>
      )}
    </Pressable>
  );
}

/** One card per category: its score and every check in it. */
export function CategoryCard({ category, findings, score }: { category: Category; findings: CheckFinding[]; score?: number }) {
  const p = useTheme();
  const info = CATEGORY_INFO[category];
  const failed = findings.filter((f) => !f.passed && f.severity !== 'info').length;
  return (
    <Card style={{ paddingVertical: space.sm }}>
      <View style={styles.cardHead}>
        <IconBadge name={info.icon} color={p.primary} size={30} />
        <Text style={[type.headline, { color: p.text, flex: 1 }]}>{info.label}</Text>
        <Text style={[type.caption, { color: failed ? p.warning : p.success, fontWeight: '600' }]}>
          {failed ? `${failed} to review` : 'All clear'}
        </Text>
        {score !== undefined && <Text style={[type.headline, type.number, { color: p.text, minWidth: 28, textAlign: 'right' }]}>{score}</Text>}
      </View>
      {findings.map((f, i) => (
        <FindingRow key={f.id} finding={f} last={i === findings.length - 1} />
      ))}
    </Card>
  );
}

const styles = StyleSheet.create({
  row: { paddingVertical: space.md },
  head: { flexDirection: 'row', alignItems: 'center', gap: space.sm },
  body: { marginTop: space.sm, marginLeft: 26, gap: space.sm },
  tip: { padding: space.md, borderRadius: 10 },
  cardHead: { flexDirection: 'row', alignItems: 'center', gap: space.md, paddingVertical: space.sm },
});
