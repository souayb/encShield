// Storage & cleanup: how full the phone is and what can be freed.
// Android can size every app and hand off to the system's uninstall and "Free up space" screens;
// iOS only lets an app clean its own cache, so there the page says where to go instead.

import React, { useCallback, useEffect, useState } from 'react';
import { Alert, AppState, Platform, StyleSheet, Text, View } from 'react-native';
import type { RootProps } from '../navigation';
import { Banner, Button, Card, Meter, Row, SectionTitle, Screen } from '../components/ui';
import { clearOwnCache, InstalledApp, listApps, openPhoneSettings, StorageInfo, storageInfo, uninstallApp } from '../native/PhoneTools';
import { appSize, BIG_CACHE_BYTES, cleanupPlan, UNUSED_AFTER_DAYS } from '../lib/cleanup';
import { ago, bytes } from '../lib/format';
import { space, type, useTheme } from '../theme';

export default function StorageScreen({ navigation }: RootProps<'Storage'>): React.JSX.Element {
  const p = useTheme();
  const [info, setInfo] = useState<StorageInfo | null>(null);
  const [apps, setApps] = useState<InstalledApp[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [clearing, setClearing] = useState(false);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      const s = await storageInfo();
      setInfo(s);
      setApps(s.canListApps && s.usageAccess ? await listApps(false) : null);
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refresh();
    // Back from Settings (Usage Access, an uninstall, "Free up space"): read everything again.
    const sub = AppState.addEventListener('change', (s) => s === 'active' && refresh());
    return () => sub.remove();
  }, [refresh]);

  async function clearCache() {
    setClearing(true);
    try {
      const freed = await clearOwnCache();
      Alert.alert('Cache cleared', freed > 0 ? `Freed ${bytes(freed)}.` : 'There was nothing to clear.');
      await refresh();
    } catch (e) {
      Alert.alert('Couldn’t clear the cache', e instanceof Error ? e.message : String(e));
    } finally {
      setClearing(false);
    }
  }

  function confirmUninstall(a: InstalledApp) {
    Alert.alert(`Uninstall ${a.label}?`, `${bytes(appSize(a))} · ${a.lastUsedAt ? `last opened ${ago(a.lastUsedAt)}` : 'no recorded use this year'}. Android will ask you to confirm.`, [
      { text: 'Cancel', style: 'cancel' },
      { text: 'Uninstall', style: 'destructive', onPress: () => uninstallApp(a.package).catch((e) => Alert.alert('Couldn’t uninstall', String(e?.message ?? e))) },
    ]);
  }

  if (!info) {
    return <Screen refreshing={refreshing} onRefresh={refresh}>{error && <Banner tone="error" title="Couldn’t read storage" message={error} />}</Screen>;
  }

  const used = info.total - info.free;
  const usedPct = info.total ? (used / info.total) * 100 : 0;
  const plan = cleanupPlan(info.ownCache, apps, info.usageAccess);
  const android = Platform.OS === 'android';

  return (
    <Screen refreshing={refreshing} onRefresh={refresh}>
      {error && <Banner tone="warning" title="Some details aren’t available" message={error} />}

      <Card>
        <View style={styles.between}>
          <Text style={[type.headline, { color: p.text }]}>{bytes(used)} used</Text>
          <Text style={[type.caption, { color: p.muted }]}>of {bytes(info.total)}</Text>
        </View>
        <View style={{ flexDirection: 'row', marginTop: space.md }}>
          <Meter value={usedPct} color={usedPct > 90 ? p.error : usedPct > 75 ? p.warning : p.primary} />
        </View>
        <Text style={[type.caption, { color: p.muted, marginTop: space.sm }]}>
          {bytes(info.free)} free{plan.total > 0 ? ` · up to ${bytes(plan.total)} can be freed below` : ''}
        </Text>
      </Card>
      {usedPct > 90 && <Banner tone="warning" title="Storage is almost full" message="Updates and photos may fail to save. Free some space below." />}

      <SectionTitle>Clean up</SectionTitle>
      <Card style={{ paddingVertical: space.sm }}>
        <Row
          icon="zap"
          title="This app’s cache"
          subtitle={info.ownCache > 0 ? `${bytes(info.ownCache)} of temporary files` : 'Nothing to clear'}
          right={<View style={{ width: 96 }}><Button label="Clear" variant="secondary" busy={clearing} disabled={info.ownCache <= 0} onPress={clearCache} /></View>}
          last={!info.canOpenFreeUpSpace}
        />
        {info.canOpenFreeUpSpace && (
          <Row icon="disk" title="Free up space" subtitle="The system tool: old downloads, backed-up photos and unused apps" onPress={() => openPhoneSettings('free_up_space')} last />
        )}
      </Card>

      {android && !info.usageAccess && (
        <Card>
          <Text style={[type.headline, { color: p.text }]}>See which apps use the most space</Text>
          <Text style={[type.caption, { color: p.muted, marginTop: space.xs, lineHeight: 19 }]}>
            Allow Usage access for Phone Connected to see each app’s size, cache and when you last opened it. It stays on the phone; nothing is uploaded.
          </Text>
          <View style={{ marginTop: space.md }}>
            <Button label="Allow usage access" icon="settings" onPress={() => openPhoneSettings('usage_access')} />
          </View>
        </Card>
      )}

      {android && info.usageAccess && apps && (
        <>
          <SectionTitle>Large caches</SectionTitle>
          {plan.caches.apps.length === 0 ? (
            <Banner tone="success" title="No large caches" message={`No app is holding more than ${bytes(BIG_CACHE_BYTES)} of cache.`} />
          ) : (
            <Card style={{ paddingVertical: space.sm }}>
              {plan.caches.apps.slice(0, 8).map((a, i, arr) => (
                <Row
                  key={a.package}
                  icon="apps"
                  title={a.label}
                  subtitle={`${bytes(a.cacheBytes ?? 0)} cache · tap, then Storage › Clear cache`}
                  onPress={() => openPhoneSettings('app', a.package)}
                  last={i === arr.length - 1}
                />
              ))}
            </Card>
          )}

          <SectionTitle right={<Text style={[type.caption, { color: p.primary, fontWeight: '600' }]} onPress={() => navigation.navigate('Apps')}>All apps</Text>}>
            Not used in {UNUSED_AFTER_DAYS} days
          </SectionTitle>
          {plan.unused.apps.length === 0 ? (
            <Banner tone="success" title="Every app has been used recently" />
          ) : (
            <Card style={{ paddingVertical: space.sm }}>
              {plan.unused.apps.slice(0, 8).map((a, i, arr) => (
                <Row
                  key={a.package}
                  icon="apps"
                  iconColor={p.warning}
                  title={a.label}
                  subtitle={`${bytes(appSize(a))} · ${a.lastUsedAt ? `last opened ${ago(a.lastUsedAt)}` : 'not opened this year'}`}
                  onPress={() => confirmUninstall(a)}
                  last={i === arr.length - 1}
                />
              ))}
            </Card>
          )}
        </>
      )}

      {android && !info.usageAccess && (
        <Card style={{ paddingVertical: space.sm }}>
          <Row icon="apps" title="All apps" subtitle="See, sort and uninstall installed apps" onPress={() => navigation.navigate('Apps')} last />
        </Card>
      )}

      {!android && (
        <Banner
          tone="info"
          title="Other apps are managed in Settings"
          message="iOS doesn’t let one app see or remove another. Open Settings › General › iPhone Storage to see what uses space, offload apps you don’t use, and delete large attachments."
        />
      )}
    </Screen>
  );
}

const styles = StyleSheet.create({
  between: { flexDirection: 'row', justifyContent: 'space-between', alignItems: 'baseline' },
});
