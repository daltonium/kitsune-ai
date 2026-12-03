import React from "react";
import { StyleSheet, TextInput } from "react-native";

import { useTheme } from "../theme/ThemeContext";
import { Body, Muted } from "./Typography";

type Props = {
  label: string;
  value: string;
  onChangeText: (value: string) => void;
  hint?: string;
  multiline?: boolean;
  maxLength?: number;
  editable?: boolean;
};

export function TextField({
  label,
  value,
  onChangeText,
  hint,
  multiline = false,
  maxLength,
  editable = true,
}: Props) {
  const { theme } = useTheme();

  return (
    <>
      <Body>{label}</Body>
      <TextInput
        accessibilityLabel={label}
        value={value}
        onChangeText={onChangeText}
        multiline={multiline}
        maxLength={maxLength}
        editable={editable}
        autoCapitalize="none"
        autoCorrect={false}
        style={[
          styles.input,
          multiline && styles.multiline,
          {
            color: theme.textPrimary,
            backgroundColor: theme.bgSecondary,
            borderColor: theme.borderColor,
          },
        ]}
      />
      {hint ? <Muted>{hint}</Muted> : null}
    </>
  );
}

const styles = StyleSheet.create({
  input: {
    borderWidth: 1,
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 15,
  },
  multiline: { minHeight: 140, textAlignVertical: "top" },
});