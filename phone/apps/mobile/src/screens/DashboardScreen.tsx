import React from 'react';
import { ScrollView, StyleSheet, Text, View } from 'react-native';

export default function DashboardScreen(): React.JSX.Element {
  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.title}>Security Score</Text>
      <View style={styles.scoreCard}>
        <Text style={styles.scoreValue}>--</Text>
        <Text style={styles.scoreBand}>Run a scan to see your score</Text>
      </View>
      <Text style={styles.sectionTitle}>Device Status</Text>
      <Text style={styles.sectionTitle}>Network Status</Text>
      <Text style={styles.sectionTitle}>Last Scan</Text>
      <Text style={styles.sectionTitle}>Alerts</Text>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  content: { padding: 16 },
  title: { fontSize: 22, fontWeight: '600', marginBottom: 12 },
  scoreCard: { padding: 24, borderRadius: 12, backgroundColor: '#f2f2f2', alignItems: 'center', marginBottom: 24 },
  scoreValue: { fontSize: 48, fontWeight: '700' },
  scoreBand: { marginTop: 8, color: '#666' },
  sectionTitle: { fontSize: 16, fontWeight: '500', marginTop: 16 },
});
