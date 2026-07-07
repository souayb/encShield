import React from 'react';
import { NavigationContainer } from '@react-navigation/native';
import { createNativeStackNavigator } from '@react-navigation/native-stack';
import DashboardScreen from './screens/DashboardScreen';
import DeviceScreen from './screens/DeviceScreen';
import NetworkScreen from './screens/NetworkScreen';
import ScanCenterScreen from './screens/ScanCenterScreen';
import HistoryScreen from './screens/HistoryScreen';

export type RootStackParamList = {
  Dashboard: undefined;
  Device: undefined;
  Network: undefined;
  ScanCenter: undefined;
  History: undefined;
};

const Stack = createNativeStackNavigator<RootStackParamList>();

export default function App(): React.JSX.Element {
  return (
    <NavigationContainer>
      <Stack.Navigator initialRouteName="Dashboard">
        <Stack.Screen name="Dashboard" component={DashboardScreen} options={{ title: 'Phone Connected' }} />
        <Stack.Screen name="Device" component={DeviceScreen} options={{ title: 'Device' }} />
        <Stack.Screen name="Network" component={NetworkScreen} options={{ title: 'Network' }} />
        <Stack.Screen name="ScanCenter" component={ScanCenterScreen} options={{ title: 'Scan Center' }} />
        <Stack.Screen name="History" component={HistoryScreen} options={{ title: 'History' }} />
      </Stack.Navigator>
    </NavigationContainer>
  );
}
