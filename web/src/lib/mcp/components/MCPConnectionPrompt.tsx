"use client";

import { useEffect, useRef, useState } from "react";
import { useTranslations } from "next-intl";
import { Button, Modal, Text } from "@opal/components";
import { SvgCheck, SvgKey, SvgServer } from "@opal/icons";
import { ContentAction } from "@opal/layouts";
import { IconLoader } from "@opal/loaders";
import type { IconProps } from "@opal/types";
import { cn } from "@opal/utils";
import type { MinimalAgent } from "@/lib/agents/types";
import type { ToolConfigurationHandle } from "@/lib/tools/hooks";
import { useMcpAuthentication } from "@/lib/mcp/hooks";
import { getMcpAuthenticationFlow } from "@/lib/mcp/auth";
import { MCPConnectionStatus } from "@/lib/mcp/types";
import { getMcpChatStatus } from "@/lib/mcp/chatStatus";
import { oauthFailureDetail } from "@/lib/oauth/launch";
import { MCPUserCredentialsContent } from "@/lib/mcp/components/MCPUserCredentialsModal";

interface MCPConnectionPromptProps {
  agent: Pick<MinimalAgent, "id" | "tools">;
  toolConfiguration: Pick<ToolConfigurationHandle, "disabledToolIds" | "ready">;
  disabled?: boolean;
  isStreaming?: boolean;
  onConnectionsClosed?: () => void;
}

function WarningKey({ className, ...props }: IconProps) {
  return (
    <SvgKey {...props} className={cn(className, "stroke-status-warning-05")} />
  );
}

function ConnectionKey({ className, ...props }: IconProps) {
  return (
    <SvgKey {...props} className={cn(className, "stroke-status-info-05")} />
  );
}

export default function MCPConnectionPrompt({
  agent,
  toolConfiguration,
  disabled = false,
  isStreaming = false,
  onConnectionsClosed,
}: MCPConnectionPromptProps) {
  const t = useTranslations("chat.mcpConnections");
  const [open, setOpen] = useState(false);
  const [openedServerIds, setOpenedServerIds] = useState<number[]>([]);
  const navigatingToCredentials = useRef(false);
  const wasStreaming = useRef(isStreaming);
  const triggerRef = useRef<HTMLElement>(null);
  const {
    servers,
    refresh,
    authenticate,
    loadingServerId,
    authenticationError,
    credentialRequest,
    cancelCredentialRequest,
    submitCredentials,
  } = useMcpAuthentication(agent.id);

  useEffect(() => {
    if (wasStreaming.current && !isStreaming) void refresh();
    wasStreaming.current = isStreaming;
  }, [isStreaming, refresh]);

  const pendingServers = servers.filter((server) => {
    const status = server.connection_status;
    // Policy blocks the server for this user. Connecting cannot fix that.
    return (
      !server.policy_blocked &&
      (status === MCPConnectionStatus.NOT_CONNECTED ||
        status === MCPConnectionStatus.REAUTH_REQUIRED) &&
      getMcpAuthenticationFlow(server) !== null &&
      agent.tools.some(
        (tool) =>
          tool.mcp_server_id === server.id &&
          tool.enabled &&
          !toolConfiguration.disabledToolIds.includes(tool.id)
      )
    );
  });
  const needsReauthentication = pendingServers.some(
    (server) => server.connection_status === MCPConnectionStatus.REAUTH_REQUIRED
  );
  // Attached and enabled, but policy blocks execution. Connecting cannot fix this.
  const blockedServers = servers.filter(
    (server) =>
      getMcpChatStatus(server) === "policy_blocked" &&
      agent.tools.some(
        (tool) =>
          tool.mcp_server_id === server.id &&
          tool.enabled &&
          !toolConfiguration.disabledToolIds.includes(tool.id)
      )
  );
  const visibleServers = servers.filter((server) =>
    openedServerIds.includes(server.id)
  );
  const triggerLabel =
    pendingServers.length > 0
      ? t("trigger.label", { count: pendingServers.length })
      : t("blocked.trigger.label", { count: blockedServers.length });
  const triggerTooltip =
    pendingServers.length > 0
      ? t("trigger.tooltip")
      : t("blocked.trigger.tooltip");

  function openConnections() {
    setOpenedServerIds(
      [...pendingServers, ...blockedServers].map((server) => server.id)
    );
    // Let open popovers dismiss on this click before the modal traps focus.
    window.setTimeout(() => setOpen(true), 0);
  }

  return (
    <>
      {(pendingServers.length > 0 || blockedServers.length > 0) &&
        toolConfiguration.ready && (
        <div className="ps-1">
          <div
            className={cn(
              "rounded-08 transition-colors",
              needsReauthentication
                ? "bg-status-warning-00"
                : "bg-status-info-00",
              disabled
                ? "opacity-50"
                : needsReauthentication
                  ? "hover:bg-status-warning-01"
                  : "hover:bg-status-info-01"
            )}
          >
            <Button
              ref={triggerRef}
              icon={needsReauthentication ? WarningKey : ConnectionKey}
              variant="default"
              prominence="tertiary"
              size="md"
              responsiveHideText
              tooltip={open ? undefined : triggerTooltip}
              aria-label={triggerLabel}
              disabled={disabled}
              onClick={openConnections}
              aria-haspopup="dialog"
            >
              {triggerLabel}
            </Button>
          </div>
        </div>
      )}
      <Modal
        open={open}
        onOpenChange={(nextOpen) => {
          // The credential page guards every close, including Dialog.Close.
          if (!credentialRequest) setOpen(nextOpen);
        }}
      >
        <Modal.Backdrop />
        {credentialRequest ? (
          <MCPUserCredentialsContent
            key={credentialRequest.server.id}
            server={credentialRequest.server}
            skipOverlay
            onSubmit={async (credentials) => {
              await submitCredentials(credentials);
              navigatingToCredentials.current = false;
            }}
            onBack={() => {
              navigatingToCredentials.current = false;
              cancelCredentialRequest();
            }}
            onDismissFocus={() => {
              if (triggerRef.current) triggerRef.current.focus();
              else onConnectionsClosed?.();
            }}
            onClose={() => {
              navigatingToCredentials.current = false;
              cancelCredentialRequest();
              setOpen(false);
            }}
          />
        ) : (
          <Modal.Content
            width="sm"
            skipOverlay
            onCloseAutoFocus={(event) => {
              if (navigatingToCredentials.current) {
                event.preventDefault();
                return;
              }
              if (triggerRef.current) {
                event.preventDefault();
                triggerRef.current.focus();
              } else if (onConnectionsClosed) {
                event.preventDefault();
                onConnectionsClosed();
              }
            }}
          >
            <Modal.Header
              icon={SvgKey}
              title={t("modal.title")}
              description={t("modal.description")}
              onClose={() => setOpen(false)}
            />
            <Modal.Body gap={3}>
              <div className="flex w-full flex-col gap-2">
                {visibleServers.map((server) => {
                  const chatStatus = getMcpChatStatus(server);
                  const connected = chatStatus === "ready";
                  const blocked = chatStatus === "policy_blocked";
                  const unavailable = chatStatus === "unavailable";
                  const reconnect =
                    server.connection_status ===
                    MCPConnectionStatus.REAUTH_REQUIRED;
                  const connecting = loadingServerId === server.id;
                  return (
                    <div
                      key={server.id}
                      className="w-full rounded-12 border border-border-01 bg-background-neutral-00 p-2"
                    >
                      <ContentAction
                        font="main-ui-action"
                        icon={connected ? SvgCheck : SvgServer}
                        color={connected ? "success" : "default"}
                        title={server.name}
                        description={
                          connected
                            ? t("connected.label")
                            : blocked
                              ? t("blocked.description")
                              : unavailable
                                ? t("unavailable.description")
                                : undefined
                        }
                        padding={2}
                        rightChildren={
                          chatStatus === "not_connected" && (
                            <div className="flex items-center pe-1">
                              <Button
                                prominence="primary"
                                size="md"
                                icon={connecting ? IconLoader : SvgKey}
                                disabled={loadingServerId !== null}
                                aria-label={t(
                                  reconnect
                                    ? "reconnect.accessibleLabel"
                                    : "connect.accessibleLabel",
                                  {
                                    server: server.name,
                                  }
                                )}
                                onClick={() => {
                                  navigatingToCredentials.current =
                                    getMcpAuthenticationFlow(server) ===
                                    "credentials";
                                  void authenticate(server);
                                }}
                              >
                                {t(
                                  connecting
                                    ? "connecting.label"
                                    : reconnect
                                      ? "reconnect.label"
                                      : "connect.label"
                                )}
                              </Button>
                            </div>
                          )
                        }
                      />
                    </div>
                  );
                })}
                {authenticationError && (
                  <div role="alert">
                    <Text font="main-ui-body" color="text-04">
                      {oauthFailureDetail(authenticationError)?.title ??
                        t("error.description")}
                    </Text>
                    {oauthFailureDetail(authenticationError) && (
                      <Text font="secondary-body" color="text-03">
                        {oauthFailureDetail(authenticationError)?.description}
                      </Text>
                    )}
                  </div>
                )}
              </div>
              <Text font="secondary-body" color="text-03">
                {t("modal.hint")}
              </Text>
            </Modal.Body>
            <Modal.Footer>
              <Button prominence="secondary" onClick={() => setOpen(false)}>
                {t("done.label")}
              </Button>
            </Modal.Footer>
          </Modal.Content>
        )}
      </Modal>
    </>
  );
}
