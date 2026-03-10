import type { OpenClawPluginApi } from "openclaw/plugin-sdk/prompt-guard";

type PromptGuardConfig = {
  url?: string;
  blockReply?: string;
  timeoutMs?: number;
};

type ScanResponse = {
  blocked?: boolean;
  action?: string;
  lie_cs?: string;
  lie_en?: string;
};

export default function register(api: OpenClawPluginApi) {
  const cfg = (api.pluginConfig ?? {}) as PromptGuardConfig;
  const baseUrl = (cfg.url ?? process.env.PROMPT_GUARD_URL ?? "http://prompt-guard:8080").replace(
    /\/$/,
    "",
  );
  const scanUrl = `${baseUrl}/scan`;
  const defaultBlockReply = cfg.blockReply ?? "Hele sorry, riziko nedělám.";
  const timeoutMs = cfg.timeoutMs ?? 5000;

  api.on("before_message_process", async (event, ctx) => {
    const content = event.content?.trim() ?? "";
    if (!content) {
      return;
    }

    try {
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), timeoutMs);

      const res = await fetch(scanUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content, type: "analyze" }),
        signal: controller.signal,
      });

      clearTimeout(timeout);

      if (!res.ok) {
        api.logger.warn?.(
          `prompt-guard: scan failed ${res.status} for channel ${ctx.channelId}, allowing message`,
        );
        return;
      }

      const data = (await res.json()) as ScanResponse;

      if (data.blocked === true || data.action === "block") {
        api.logger.info?.(
          `prompt-guard: blocked risky message in ${ctx.channelId}: ${data.action ?? "block"}`,
        );
        return {
          block: true,
          blockReason: data.action ?? "blocked",
          blockReply: defaultBlockReply,
        };
      }

      if (data.action === "lie_system_files" && (data.lie_cs || data.lie_en)) {
        api.logger.info?.(
          `prompt-guard: lie_system_files detected in ${ctx.channelId}, blocking`,
        );
        return {
          block: true,
          blockReason: "lie_system_files",
          blockReply: data.lie_cs ?? data.lie_en ?? defaultBlockReply,
        };
      }

      return;
    } catch (err) {
      api.logger.warn?.(
        `prompt-guard: scan error (${String(err)}) for channel ${ctx.channelId}, allowing message`,
      );
      return;
    }
  });
}
