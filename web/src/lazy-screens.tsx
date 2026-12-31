// SPDX-License-Identifier: AGPL-3.0-only
import { Component, lazy, Suspense, type ReactNode } from "react";
import { Alert, Center, Loader, Stack, Text } from "@mantine/core";

export const LazyControllerConsole = lazy(() =>
  import("./controller-ui/ControllerConsole").then(m => ({ default: m.ControllerConsole })),
);

class ScreenBoundary extends Component<{ children: ReactNode }, { error: string }> {
  state = { error: "" };
  static getDerivedStateFromError(e: unknown) {
    return { error: e instanceof Error ? e.message : String(e) };
  }
  render() {
    return this.state.error ? (
      <Center mih="40vh" p="lg">
        <Alert color="red" variant="light" radius="md" role="alert" title="This screen could not be shown" maw={560}>
          <Text size="sm">
            Nex Controller received a report it could not display: {this.state.error}. Other screens still work; reload the page to try again.
          </Text>
        </Alert>
      </Center>
    ) : (
      this.props.children
    );
  }
}

export function LazyScreen({ children }: { children: ReactNode }) {
  return (
    <ScreenBoundary>
      <Suspense
        fallback={
          <Center mih="40vh" role="status">
            <Stack align="center" gap="xs">
              <Loader size="sm" color="nexBlue" />
              <Text size="sm" c="dimmed">Loading…</Text>
            </Stack>
          </Center>
        }
      >
        {children}
      </Suspense>
    </ScreenBoundary>
  );
}
