// Shared building blocks so every screen has the same spacing, cards, rows and badges.

import React, { ReactNode } from 'react';
import { ActivityIndicator, Pressable, RefreshControl, ScrollView, StyleProp, StyleSheet, Text, View, ViewStyle } from 'react-native';
import Svg, { Circle } from 'react-native-svg';
import type { Severity } from '../native/SecurityEngine';
import { radius, severityColor, space, tint, type, useTheme } from '../theme';
import Icon, { IconName } from './Icon';

export function Screen({ children, refreshing, onRefresh }: { children: ReactNode; refreshing?: boolean; onRefresh?: () => void }) {
  const p = useTheme();
  return (
    <ScrollView
      style={{ flex: 1, backgroundColor: p.bg }}
      contentContainerStyle={styles.screen}
      contentInsetAdjustmentBehavior="automatic"
      refreshControl={onRefresh ? <RefreshControl refreshing={!!refreshing} onRefresh={onRefresh} tintColor={p.muted} /> : undefined}
    >
      {children}
    </ScrollView>
  );
}

export function Card({ children, style, onPress }: { children: ReactNode; style?: StyleProp<ViewStyle>; onPress?: () => void }) {
  const p = useTheme();
  const base = [styles.card, { backgroundColor: p.card, borderColor: p.border }, style];
  if (!onPress) return <View style={base}>{children}</View>;
  return (
    <Pressable onPress={onPress} style={({ pressed }) => [base, pressed && { opacity: 0.7 }]}>
      {children}
    </Pressable>
  );
}

export function SectionTitle({ children, right }: { children: ReactNode; right?: ReactNode }) {
  const p = useTheme();
  return (
    <View style={styles.sectionRow}>
      <Text style={[type.overline, { color: p.muted }]}>{children}</Text>
      {right}
    </View>
  );
}

/** A tinted round icon, used at the start of list rows and stat tiles. */
export function IconBadge({ name, color, size = 34 }: { name: IconName; color: string; size?: number }) {
  return (
    <View style={[styles.iconBadge, { width: size, height: size, borderRadius: size / 2.6, backgroundColor: tint(color, 0.14) }]}>
      <Icon name={name} size={size * 0.55} color={color} />
    </View>
  );
}

export function Row({
  icon,
  iconColor,
  title,
  subtitle,
  right,
  onPress,
  last,
}: {
  icon?: IconName;
  iconColor?: string;
  title: string;
  subtitle?: string;
  right?: ReactNode;
  onPress?: () => void;
  last?: boolean;
}) {
  const p = useTheme();
  const content = (
    <View style={[styles.row, !last && { borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: p.border }]}>
      {icon && <IconBadge name={icon} color={iconColor ?? p.primary} />}
      <View style={styles.rowText}>
        <Text style={[type.body, { color: p.text, fontWeight: '500' }]} numberOfLines={2}>
          {title}
        </Text>
        {!!subtitle && (
          <Text style={[type.caption, { color: p.muted, marginTop: 2 }]} numberOfLines={3}>
            {subtitle}
          </Text>
        )}
      </View>
      {right}
      {onPress && <Icon name="chevron" size={16} color={p.faint} />}
    </View>
  );
  if (!onPress) return content;
  return (
    <Pressable onPress={onPress} style={({ pressed }) => pressed && { opacity: 0.6 }}>
      {content}
    </Pressable>
  );
}

const SEVERITY_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

export function SeverityBadge({ severity, label }: { severity: Severity; label?: string }) {
  const p = useTheme();
  const c = severityColor(p, severity);
  return <Pill color={c} label={label ?? SEVERITY_LABEL[severity]} />;
}

export function Pill({ color, label }: { color: string; label: string }) {
  return (
    <View style={[styles.pill, { backgroundColor: tint(color, 0.14) }]}>
      <Text style={[styles.pillText, { color }]}>{label}</Text>
    </View>
  );
}

export function Chip({ label, active, onPress, count }: { label: string; active: boolean; onPress: () => void; count?: number }) {
  const p = useTheme();
  return (
    <Pressable onPress={onPress} style={[styles.chip, { backgroundColor: active ? p.primary : p.card, borderColor: active ? p.primary : p.border }]}>
      <Text style={[type.caption, { color: active ? p.onPrimary : p.text, fontWeight: '600' }]}>
        {label}
        {count !== undefined ? `  ${count}` : ''}
      </Text>
    </Pressable>
  );
}

export function Button({
  label,
  onPress,
  icon,
  busy,
  disabled,
  variant = 'primary',
}: {
  label: string;
  onPress: () => void;
  icon?: IconName;
  busy?: boolean;
  disabled?: boolean;
  variant?: 'primary' | 'secondary';
}) {
  const p = useTheme();
  const primary = variant === 'primary';
  const fg = primary ? p.onPrimary : p.text;
  return (
    <Pressable
      onPress={onPress}
      disabled={disabled || busy}
      style={({ pressed }) => [
        styles.button,
        { backgroundColor: primary ? p.primary : p.elevated, opacity: disabled ? 0.5 : pressed ? 0.8 : 1 },
      ]}
    >
      {busy ? <ActivityIndicator color={fg} size="small" /> : icon ? <Icon name={icon} size={18} color={fg} /> : null}
      <Text style={[type.headline, { color: fg }]}>{label}</Text>
    </Pressable>
  );
}

/** The circular score gauge: the arc fills to the score and takes the band's color. */
export function ScoreRing({ score, color, size = 132, label }: { score: number | null; color: string; size?: number; label?: string }) {
  const p = useTheme();
  const stroke = 10;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const filled = score === null ? 0 : Math.max(0, Math.min(100, score)) / 100;
  return (
    <View style={{ width: size, height: size, alignItems: 'center', justifyContent: 'center' }}>
      <Svg width={size} height={size} style={StyleSheet.absoluteFill}>
        <Circle cx={size / 2} cy={size / 2} r={r} stroke={p.elevated} strokeWidth={stroke} fill="none" />
        <Circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={color}
          strokeWidth={stroke}
          fill="none"
          strokeLinecap="round"
          strokeDasharray={`${c * filled} ${c}`}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </Svg>
      <Text style={[{ fontSize: size * 0.3, fontWeight: '700', color: p.text }, type.number]}>{score ?? '–'}</Text>
      {!!label && <Text style={[type.caption, { color: p.muted }]}>{label}</Text>}
    </View>
  );
}

/** A thin horizontal meter (category scores, storage). */
export function Meter({ value, color }: { value: number; color: string }) {
  const p = useTheme();
  return (
    <View style={[styles.meter, { backgroundColor: p.elevated }]}>
      <View style={{ width: `${Math.max(0, Math.min(100, value))}%`, height: '100%', borderRadius: radius.pill, backgroundColor: color }} />
    </View>
  );
}

export function Stat({ label, value, color, icon }: { label: string; value: string | number; color?: string; icon?: IconName }) {
  const p = useTheme();
  return (
    <Card style={styles.stat}>
      {icon && <Icon name={icon} size={18} color={color ?? p.muted} />}
      <Text style={[{ fontSize: 22, fontWeight: '700', color: color ?? p.text, marginTop: icon ? space.sm : 0 }, type.number]}>{value}</Text>
      <Text style={[type.caption, { color: p.muted }]} numberOfLines={2}>
        {label}
      </Text>
    </Card>
  );
}

export function EmptyState({ icon, title, message, action }: { icon: IconName; title: string; message: string; action?: ReactNode }) {
  const p = useTheme();
  return (
    <Card style={styles.empty}>
      <IconBadge name={icon} color={p.primary} size={48} />
      <Text style={[type.headline, { color: p.text, marginTop: space.md, textAlign: 'center' }]}>{title}</Text>
      <Text style={[type.caption, { color: p.muted, marginTop: space.xs, textAlign: 'center', lineHeight: 19 }]}>{message}</Text>
      {action && <View style={{ marginTop: space.lg, alignSelf: 'stretch' }}>{action}</View>}
    </Card>
  );
}

/** A colored notice: errors, platform limits, tips. */
export function Banner({ tone, icon, title, message }: { tone: 'info' | 'warning' | 'error' | 'success'; icon?: IconName; title: string; message?: string }) {
  const p = useTheme();
  const color = { info: p.info, warning: p.warning, error: p.error, success: p.success }[tone];
  return (
    <View style={[styles.banner, { backgroundColor: tint(color, 0.1), borderColor: tint(color, 0.3) }]}>
      <Icon name={icon ?? (tone === 'success' ? 'checkCircle' : tone === 'info' ? 'info' : 'alert')} size={18} color={color} />
      <View style={{ flex: 1 }}>
        <Text style={[type.caption, { color: p.text, fontWeight: '600' }]}>{title}</Text>
        {!!message && <Text style={[type.caption, { color: p.muted, marginTop: 2, lineHeight: 18 }]}>{message}</Text>}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: { padding: space.lg, paddingBottom: space.xl * 2, gap: space.md },
  card: { borderRadius: radius.lg, borderWidth: StyleSheet.hairlineWidth, padding: space.lg },
  sectionRow: { flexDirection: 'row', alignItems: 'center', justifyContent: 'space-between', marginTop: space.md, paddingHorizontal: space.xs },
  iconBadge: { alignItems: 'center', justifyContent: 'center' },
  row: { flexDirection: 'row', alignItems: 'center', gap: space.md, paddingVertical: space.md },
  rowText: { flex: 1 },
  pill: { paddingHorizontal: 8, paddingVertical: 3, borderRadius: radius.pill, alignSelf: 'flex-start' },
  pillText: { fontSize: 11, fontWeight: '700', letterSpacing: 0.2 },
  chip: { paddingHorizontal: 12, paddingVertical: 7, borderRadius: radius.pill, borderWidth: StyleSheet.hairlineWidth },
  button: { flexDirection: 'row', alignItems: 'center', justifyContent: 'center', gap: space.sm, paddingVertical: 14, borderRadius: radius.md },
  meter: { height: 6, borderRadius: radius.pill, overflow: 'hidden', flex: 1 },
  stat: { flex: 1, padding: space.md, minHeight: 92 },
  empty: { alignItems: 'center', paddingVertical: space.xl },
  banner: { flexDirection: 'row', gap: space.sm, padding: space.md, borderRadius: radius.md, borderWidth: StyleSheet.hairlineWidth },
});
