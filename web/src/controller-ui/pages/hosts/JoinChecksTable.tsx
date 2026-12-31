// SPDX-License-Identifier: AGPL-3.0-only
// The checks Nex Core runs before a host joins a cluster, as reported in join-candidates.
import { Table, Text } from "@mantine/core";
import { StatusBadge } from "../..";
import type { Candidate } from "../../../cluster-types";
import { statusLabel } from "../../../labels";

export function JoinChecksTable({ rows }: { rows: NonNullable<Candidate["rows"]> }) {
  return (
    <Table.ScrollContainer minWidth={420}>
      <Table className="nex-table" verticalSpacing="xs">
        <Table.Thead>
          <Table.Tr>
            <Table.Th>Check</Table.Th>
            <Table.Th>Detail</Table.Th>
            <Table.Th>Result</Table.Th>
          </Table.Tr>
        </Table.Thead>
        <Table.Tbody>
          {rows.map((row, idx) => (
            <Table.Tr key={`${row.check}-${idx}`}>
              <Table.Td>{row.check}</Table.Td>
              <Table.Td>
                <Text size="xs">{row.subject}</Text>
                {row.detail && (
                  <Text size="xs" c="dimmed">
                    {row.detail}
                  </Text>
                )}
              </Table.Td>
              <Table.Td>
                <StatusBadge
                  size="xs"
                  status={row.result === "compatible" ? "ok" : row.result === "will_not_converge" ? "warning" : "failed"}
                  label={statusLabel(row.result)}
                />
              </Table.Td>
            </Table.Tr>
          ))}
        </Table.Tbody>
      </Table>
    </Table.ScrollContainer>
  );
}
