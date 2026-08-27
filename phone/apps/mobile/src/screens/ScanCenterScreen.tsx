import React, { useState } from 'react';
import { Alert, Pressable, ScrollView, StyleSheet, Text, View } from 'react-native';
import { runScan, ScanKind } from '../services/ScanOrchestrator';
import { ScanResult } from '../native/SecurityEngine';

const SCAN_OPTIONS: { kind: ScanKind; label: string }[] = [
  { kind: 'quick', label: 'Quick Scan' },
  { kind: 'full_device', label: 'Full Device Scan' },
  { kind: 'network', label: 'Network Scan' },
  { kind: 'privacy', label: 'Privacy Scan' },
  { kind: 'config_review', label: 'Configuration Review' },
];

export default function ScanCenterScreen(): React.JSX.Element {
  const [runningScan, setRunningScan] = useState<ScanKind | null>(null);
  const [lastResult, setLastResult] = useState<ScanResult | null>(null);

  async function handleRunScan(kind: ScanKind) {
    setRunningScan(kind);
    try {
      const result = await runScan(kind);
      setLastResult(result);
    } catch (err) {
      Alert.alert('Scan failed', err instanceof Error ? err.message : 'Unknown error');
    } finally {
      setRunningScan(null);
    }
  }

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      {SCAN_OPTIONS.map((option) => (
        <Pressable
          key={option.kind}
          style={styles.button}
          disabled={runningScan !== null}
          onPress={() => handleRunScan(option.kind)}
        >
          <Text style={styles.buttonLabel}>
            {runningScan === option.kind ? 'Running…' : option.label}
          </Text>
        </Pressable>
      ))}

      {lastResult && (
        <View style={styles.resultCard}>
          <Text style={styles.resultScore}>{lastResult.overallScore}</Text>
          <Text style={styles.resultBand}>{lastResult.scoreBand}</Text>
        </View>
      )}
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  content: { padding: 16 },
  button: {
    padding: 16,
    borderRadius: 10,
    backgroundColor: '#111',
    marginBottom: 12,
  },
  buttonLabel: { color: '#fff', fontSize: 16, textAlign: 'center' },
  resultCard: { padding: 24, borderRadius: 12, backgroundColor: '#f2f2f2', alignItems: 'center', marginTop: 16 },
  resultScore: { fontSize: 40, fontWeight: '700' },
  resultBand: { marginTop: 8, color: '#666' },
});
