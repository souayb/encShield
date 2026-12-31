// Apps: everything installed, sortable, with uninstall (Android). On iOS the page explains why
// an app can't do this there.

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Alert, AppState, Platform, ScrollView, StyleSheet, Text, TextInput, View } from 'react-native';
import { Banner, Button, Card, Chip, EmptyState, Pill, Row, SectionTitle, Screen } from '../components/ui';
import { InstalledApp, isInstalled, listApps, openPhoneSettings, storageInfo, uninstallApp } from '../native/PhoneTools';
import { appSize, AppSort, searchApps, sortApps, UNUSED_AFTER_DAYS, unusedApps } from '../lib/cleanup';
import { ago, bytes, dateOnly } from '../lib/format';
import { radius, space, type, useTheme } from '../theme';

const SORTS: { key: AppSort; label: string }[] = [
  { key: 'size', label: 'Largest' },
  { key: 'unused', label: 'Least used' },
  { key: 'recent', label: 'Newest' },
  { key: 'name', label: 'Name' },
];

const STORE_LABEL: Record<string, string> = {
  'com.android.vending': 'Play Store',
  'com.google.android.packageinstaller': 'Package installer',
  'com.android.packageinstaller': 'Package installer',
  'com.amazon.venezia': 'Amazon Appstore',
  'com.sec.android.app.samsungapps': 'Galaxy Store',
};

export default function AppsScreen(): React.JSX.Element {
  const p = useTheme();
  const [apps, setApps] = useState<InstalledApp[] | null>(null);
  const [usageAccess, setUsageAccess] = useState(false);
  const [showSystem, setShowSystem] = useState(false);
  const [sort, setSort] = useState<AppSort>('size');
  const [query, setQuery] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  // The app whose uninstall dialog is open: checked when the user comes back.
  const pending = useRef<InstalledApp | null>(null);

  const refresh = useCallback(async () => {
    if (Platform.OS !== 'android') return;
    setRefreshing(true);
    try {
      const [s, list] = await Promise.all([storageInfo(), listApps(showSystem)]);
      setUsageAccess(s.usageAccess);
      setApps(list);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRefreshing(false);
    }
  }, [showSystem]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  useEffect(() => {
    const sub = AppState.addEventListener('change', async (s) => {
      if (s !== 'active') return;
      const app = pending.current;
      pending.current = null;
      if (app && !(await isInstalled(app.package).catch(() => true))) {
        setApps((cur) => cur?.filter((a) => a.package !== app.package) ?? cur);
        setSelected(null);
        Alert.alert('Uninstalled', `${app.label} was removed, freeing about ${bytes(appSize(app))}.`);
      }
      refresh();
    });
    return () => sub.remove();
  }, [refresh]);

  const unused = useMemo(() => new Set(usageAccess && apps ? unusedApps(apps).map((a) => a.package) : []), [apps, usageAccess]);
  const shown = useMemo(() => (apps ? sortApps(searchApps(apps, query), sort) : []), [apps, query, sort]);
  const totalSize = useMemo(() => (apps ?? []).reduce((s, a) => s + appSize(a), 0), [apps]);

  async function uninstall(a: InstalledApp) {
    try {
      pending.current = a;
      await uninstallApp(a.package);
    } catch (e) {
      pending.current = null;
      Alert.alert('Couldn’t uninstall', e instanceof Error ? e.message : String(e));
    }
  }

  if (Platform.OS !== 'android') {
    return (
      <Screen>
        <EmptyState
          icon="apps"
          title="Managed by iOS"
          message="iOS keeps every app in its own sandbox, so one app can’t list, size or uninstall another. To remove apps, press and hold an icon on the Home Screen, or use Settings › General › iPhone Storage, which can also offload apps you don’t use."
        />
      </Screen>
    );
  }

  return (
    <Screen refreshing={refreshing} onRefresh={refresh}>
      {error && <Banner tone="error" title="Couldn’t list apps" message={error} />}
      {!usageAccess && (
        <Card>
          <Text style={[type.caption, { color: p.muted, lineHeight: 19 }]}>
            Sizes shown are the app packages only. Allow Usage access to add data and cache sizes and when each app was last opened.
          </Text>
          <View style={{ marginTop: space.md }}>
            <Button label="Allow usage access" variant="secondary" icon="settings" onPress={() => openPhoneSettings('usage_access')} />
          </View>
        </Card>
      )}

      <TextInput
        value={query}
        onChangeText={setQuery}
        placeholder="Search apps"
        placeholderTextColor={p.faint}
        autoCorrect={false}
        autoCapitalize="none"
        clearButtonMode="while-editing"
        style={[styles.search, { backgroundColor: p.card, borderColor: p.border, color: p.text }]}
      />
      <ScrollView horizontal showsHorizontalScrollIndicator={false} contentContainerStyle={styles.chips}>
        {SORTS.filter((s) => usageAccess || s.key !== 'unused').map((s) => (
          <Chip key={s.key} label={s.label} active={sort === s.key} onPress={() => setSort(s.key)} />
        ))}
        <Chip label="System apps" active={showSystem} onPress={() => setShowSystem((v) => !v)} />
      </ScrollView>

      {apps && (
        <SectionTitle>
          {shown.length} app{shown.length === 1 ? '' : 's'}
          {totalSize > 0 ? ` · ${bytes(totalSize)}` : ''}
        </SectionTitle>
      )}
      {apps && shown.length === 0 && <Banner tone="info" title={query ? `No app matches “${query}”` : 'No apps to show'} />}
      {shown.length > 0 && (
        <Card style={{ paddingVertical: space.sm }}>
          {shown.map((a, i) => {
            const open = selected === a.package;
            return (
              <View key={a.package}>
                <Row
                  icon="apps"
                  iconColor={unused.has(a.package) ? p.warning : a.system ? p.faint : p.primary}
                  title={a.label}
                  subtitle={[
                    appSize(a) > 0 ? bytes(appSize(a)) : null,
                    usageAccess ? (a.lastUsedAt ? `opened ${ago(a.lastUsedAt)}` : 'not opened this year') : `installed ${dateOnly(a.installedAt)}`,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                  right={unused.has(a.package) ? <Pill color={p.warning} label={`${UNUSED_AFTER_DAYS}+ days`} /> : a.system ? <Pill color={p.faint} label="System" /> : undefined}
                  onPress={() => setSelected(open ? null : a.package)}
                  last={i === shown.length - 1 && !open}
                />
                {open && (
                  <View style={[styles.detail, i !== shown.length - 1 && { borderBottomWidth: StyleSheet.hairlineWidth, borderBottomColor: p.border }]}>
                    <Text style={[type.caption, { color: p.muted, lineHeight: 19 }]}>
                      {a.package}
                      {a.version ? ` · version ${a.version}` : ''}
                      {'\n'}Installed {dateOnly(a.installedAt)}
                      {a.updatedAt > a.installedAt ? `, updated ${dateOnly(a.updatedAt)}` : ''}
                      {a.installer ? `\nFrom ${STORE_LABEL[a.installer] ?? a.installer}` : a.system ? '' : '\nInstalled outside an app store'}
                      {a.dataBytes !== undefined ? `\nApp ${bytes(a.appBytes ?? 0)} · data ${bytes(a.dataBytes)} · cache ${bytes(a.cacheBytes ?? 0)}` : ''}
                    </Text>
                    <View style={styles.actions}>
                      <View style={{ flex: 1 }}>
                        <Button label="App settings" variant="secondary" onPress={() => openPhoneSettings('app', a.package)} />
                      </View>
                      {a.canUninstall && (
                        <View style={{ flex: 1 }}>
                          <Button label="Uninstall" icon="x" onPress={() => uninstall(a)} />
                        </View>
                      )}
                    </View>
                    {!a.canUninstall && (
                      <Text style={[type.caption, { color: p.faint, marginTop: space.sm }]}>
                        {a.self ? 'This is Phone Connected.' : 'System apps can’t be uninstalled; you can disable some from App settings.'}
                      </Text>
                    )}
                  </View>
                )}
              </View>
            );
          })}
        </Card>
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  search: { borderRadius: radius.md, borderWidth: StyleSheet.hairlineWidth, paddingHorizontal: space.md, paddingVertical: 10, fontSize: 15 },
  chips: { gap: space.sm, paddingVertical: 2 },
  detail: { paddingBottom: space.md, paddingLeft: 34 + space.md },
  actions: { flexDirection: 'row', gap: space.sm, marginTop: space.md },
});
