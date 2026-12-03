import React from "react";
import { StyleSheet, View } from "react-native";

import { useTheme } from "../theme/ThemeContext";
import { Body } from "./Typography";

export function ErrorNotice({ message }: { message: string }) {
  const { theme } = useTheme();
  if (!message) return null;

  return (
    <View
      accessibilityRole="alert"
      style={[styles.box, { borderLeftColor: theme.accentPrimary }]}
    >
      <Body>{message}</Body>
    </View>
  );
}

const styles = StyleSheet.create({
  box: { borderLeftWidth: 3, paddingLeft: 12, marginVertical: 6 },
});