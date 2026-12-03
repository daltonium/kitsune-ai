import React from "react";
import { StyleSheet, Text, View } from "react-native";

import { useTheme } from "../theme/ThemeContext";

export function RiskBadge({ level }: { level: string }) {
  const { theme } = useTheme();
  const palette: Record<string, { bg: string; fg: string }> = {
    critical: { bg: theme.accentPrimary, fg: theme.kitsuneWhite },
    high: { bg: theme.kitsuneDeepRed, fg: theme.kitsuneWhite },
    medium: { bg: theme.accentPremium, fg: theme.kitsuneBlack },
    low: { bg: theme.bgHover, fg: theme.textPrimary },
  };
  const colors = palette[level] ?? palette.low;

  return (
    <View style={[styles.badge, { backgroundColor: colors.bg }]}>
      <Text style={[styles.text, { color: colors.fg }]}>
        {level.toUpperCase()} RISK
      </Text>
    </View>
  );
}

const styles = StyleSheet.create({
  badge: {
    alignSelf: "flex-start",
    borderRadius: 6,
    paddingHorizontal: 10,
    paddingVertical: 4,
  },
  text: { fontSize: 12, fontWeight: "700", letterSpacing: 0.5 },
});