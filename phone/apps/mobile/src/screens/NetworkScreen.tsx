// Network: the current connection and how private it is.

import React, { useCallback, useEffect, useState } from 'react';
import { Text } from 'react-native';
import { Banner, Card, SectionTitle, Screen } from '../components/ui';
import { CategoryCard } from '../components/Findings';
import { CheckFinding } from '../native/SecurityEngine';
import { probe } from '../services/ScanOrchestrator';
import { issues } from '../lib/scoring';
import { space, type, useTheme } from '../theme';

export default function NetworkScreen(): React.JSX.Element {
  const p = useTheme();
  const [findings, setFindings] = useState<CheckFinding[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    try {
      setFindings(await probe('network'));
      setError(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const todo = findings ? issues(findings) : [];

  return (
    <Screen refreshing={refreshing} onRefresh={refresh}>
      {error && <Banner tone="error" title="Couldn’t read the network" message={error} />}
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
              Wi-Fi encryption type without location access, so it isn’t shown here.
            </Text>
          </Card>
        </>
      )}
    </Screen>
  );
}
