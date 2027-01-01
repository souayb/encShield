import React, { useEffect } from 'react';
import { StatusBar } from 'react-native';
import { DarkTheme, DefaultTheme, LinkingOptions, NavigationContainer, Theme } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import { createBottomTabNavigator } from '@react-navigation/bottom-tabs';
import { SafeAreaProvider } from 'react-native-safe-area-context';
import Icon, { IconName } from './components/Icon';
import { useTheme } from './theme';
import { RootStackParamList, TabParamList } from './navigation';
import { admin, startAdminWatch, unseenChanges } from './lib/adminWatch';
import { loadHistory } from './services/ScanOrchestrator';
import OverviewScreen from './screens/DashboardScreen';
import ScanCenterScreen from './screens/ScanCenterScreen';
import AdminAccessScreen from './screens/AdminAccessScreen';
import HistoryScreen from './screens/HistoryScreen';
import DeviceScreen from './screens/DeviceScreen';
import NetworkScreen from './screens/NetworkScreen';
import ScanResultScreen from './screens/ScanResultScreen';
import StorageScreen from './screens/StorageScreen';
import AppsScreen from './screens/AppsScreen';

export type { RootStackParamList } from './navigation';

/** phoneconnected://admin, …/scan, …/history, …/device, …/network, …/storage, …/apps open those pages directly. */
const linking: LinkingOptions<RootStackParamList> = {
  prefixes: ['phoneconnected://'],
  config: {
    screens: {
      Tabs: { screens: { Overview: 'overview', Scan: 'scan', Admin: 'admin', History: 'history' } },
      Device: 'device',
      Network: 'network',
      Storage: 'storage',
      Apps: 'apps',
    },
  },
};

const Stack = createNativeStackNavigator<RootStackParamList>();
const Tab = createBottomTabNavigator<TabParamList>();

const TAB_ICONS: Record<keyof TabParamList, IconName> = {
  Overview: 'home',
  Scan: 'scan',
  Admin: 'key',
  History: 'clock',
};

function Tabs() {
  const p = useTheme();
  const unseen = admin.use((s) => unseenChanges(s.events, s.seenUntil));
  return (
    <Tab.Navigator
      screenOptions={({ route }) => ({
        tabBarIcon: ({ color, size }) => <Icon name={TAB_ICONS[route.name]} size={size - 2} color={color} />,
        tabBarActiveTintColor: p.primary,
        tabBarInactiveTintColor: p.faint,
        tabBarStyle: { backgroundColor: p.card, borderTopColor: p.border },
        tabBarLabelStyle: { fontSize: 11, fontWeight: '600' },
        headerStyle: { backgroundColor: p.bg },
        headerShadowVisible: false,
        headerTitleStyle: { color: p.text, fontWeight: '700', fontSize: 17 },
        headerTitleAlign: 'center',
      })}
    >
      <Tab.Screen name="Overview" component={OverviewScreen} options={{ title: 'Phone Connected', tabBarLabel: 'Overview' }} />
      <Tab.Screen name="Scan" component={ScanCenterScreen} options={{ title: 'Scan' }} />
      <Tab.Screen
        name="Admin"
        component={AdminAccessScreen}
        options={{
          title: 'Admin Access',
          tabBarLabel: 'Admin',
          tabBarBadge: unseen > 0 ? unseen : undefined,
          tabBarBadgeStyle: { backgroundColor: p.warning, color: '#1c1400', fontSize: 11 },
        }}
      />
      <Tab.Screen name="History" component={HistoryScreen} />
    </Tab.Navigator>
  );
}

export default function App(): React.JSX.Element {
  const p = useTheme();
  useEffect(() => {
    loadHistory();
    return startAdminWatch();
  }, []);

  const base = p.dark ? DarkTheme : DefaultTheme;
  const navTheme: Theme = {
    ...base,
    colors: { ...base.colors, primary: p.primary, background: p.bg, card: p.bg, text: p.text, border: p.border, notification: p.warning },
  };

  return (
    <SafeAreaProvider>
      <StatusBar barStyle={p.dark ? 'light-content' : 'dark-content'} />
      <NavigationContainer theme={navTheme} linking={linking}>
        <Stack.Navigator screenOptions={{ headerShadowVisible: false, headerTintColor: p.primary, headerTitleStyle: { color: p.text }, headerBackButtonDisplayMode: 'minimal' }}>
          <Stack.Screen name="Tabs" component={Tabs} options={{ headerShown: false }} />
          <Stack.Screen name="Device" component={DeviceScreen} options={{ title: 'Device' }} />
          <Stack.Screen name="Network" component={NetworkScreen} options={{ title: 'Network' }} />
          <Stack.Screen name="Storage" component={StorageScreen} options={{ title: 'Storage & cleanup' }} />
          <Stack.Screen name="Apps" component={AppsScreen} options={{ title: 'Apps' }} />
          <Stack.Screen name="ScanResult" component={ScanResultScreen} options={{ title: 'Scan result' }} />
        </Stack.Navigator>
      </NavigationContainer>
    </SafeAreaProvider>
  );
}
