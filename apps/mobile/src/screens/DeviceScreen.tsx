import React from 'react';
import { ScrollView, StyleSheet, Text } from 'react-native';

export default function DeviceScreen(): React.JSX.Element {
  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.sectionTitle}>Device Information</Text>
      <Text style={styles.sectionTitle}>Operating System</Text>
      <Text style={styles.sectionTitle}>Storage</Text>
      <Text style={styles.sectionTitle}>Memory</Text>
      <Text style={styles.sectionTitle}>Security Configuration</Text>
      <Text style={styles.sectionTitle}>Encryption Status</Text>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  content: { padding: 16 },
  sectionTitle: { fontSize: 16, fontWeight: '500', marginTop: 16 },
});
