import { getMcpChatStatus } from "@/lib/mcp/chatStatus";
import { MCPConnectionStatus } from "@/lib/mcp/types";

describe("getMcpChatStatus", () => {
  it("reports a connected, unblocked server as ready", () => {
    expect(
      getMcpChatStatus({
        policy_blocked: false,
        connection_status: MCPConnectionStatus.CONNECTED,
      })
    ).toBe("ready");
  });

  it("never reports a blocked server as ready, even when connected", () => {
    expect(
      getMcpChatStatus({
        policy_blocked: true,
        connection_status: MCPConnectionStatus.CONNECTED,
      })
    ).toBe("policy_blocked");
  });

  it("reports a blocked server as policy_blocked, not disconnected", () => {
    expect(
      getMcpChatStatus({
        policy_blocked: true,
        connection_status: MCPConnectionStatus.NOT_CONNECTED,
      })
    ).toBe("policy_blocked");
  });

  it("reports not connected and reauth-required servers as not_connected", () => {
    expect(
      getMcpChatStatus({
        policy_blocked: false,
        connection_status: MCPConnectionStatus.NOT_CONNECTED,
      })
    ).toBe("not_connected");
    expect(
      getMcpChatStatus({
        policy_blocked: false,
        connection_status: MCPConnectionStatus.REAUTH_REQUIRED,
      })
    ).toBe("not_connected");
  });

  it("reports a missing status as unavailable", () => {
    expect(
      getMcpChatStatus({ policy_blocked: false, connection_status: null })
    ).toBe("unavailable");
  });
});
