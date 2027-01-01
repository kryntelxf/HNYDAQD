import { MCPConnectionStatus, type MCPServer } from "@/lib/mcp/types";

/** What chat shows for one MCP server. */
export type MCPChatStatus =
  | "ready"
  | "policy_blocked"
  | "not_connected"
  | "unavailable";

/**
 * Policy wins over stored credentials. A server that policy blocks never reads
 * as ready, even when its connection_status is CONNECTED.
 */
export function getMcpChatStatus(
  server: Pick<MCPServer, "policy_blocked" | "connection_status">
): MCPChatStatus {
  if (server.policy_blocked) return "policy_blocked";
  switch (server.connection_status) {
    case MCPConnectionStatus.CONNECTED:
      return "ready";
    case MCPConnectionStatus.NOT_CONNECTED:
    case MCPConnectionStatus.REAUTH_REQUIRED:
      return "not_connected";
    default:
      return "unavailable";
  }
}
