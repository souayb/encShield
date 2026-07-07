import React from 'react';
import { ScrollView, StyleSheet, Text } from 'react-native';

export default function HistoryScreen(): React.JSX.Element {
  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.placeholder}>
        Previous scan results will appear here once local history storage is wired up.
      </Text>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  content: { padding: 16 },
  placeholder: { color: '#666' },
});
