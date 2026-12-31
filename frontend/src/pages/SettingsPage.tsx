import { useCallback, useEffect, useState } from "react";
import { Bot, Check, Moon, RefreshCw, RotateCcw, Save, Sun } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { ROLE_LABELS } from "../lib/format";
import type { AiSettings, AiSettingsUpdate } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useThemeStore } from "../stores/theme";
import { toast } from "../stores/toast";
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ErrorBanner,
  InfoNote,
  LoadingBlock,
  PageHeader,
  SegmentedControl,
  Select,
  cn,
} from "../components/ui";

type SettingsTab = "provider" | "prompt" | "appearance";

const PROVIDER_LABELS: Record<string, string> = {
  internal: "Internal LLM",
  openai_compatible: "OpenAI-compatible",
  azure_openai: "Azure OpenAI",
  ollama: "Ollama",
  zdr_gateway: "ZDR Gateway",
};

const PROMPT_TOKENS = ["{component}", "{kind}", "{trust_boundary}", "{category}", "{guided_prompts}", "{evidence}"];

function Toggle({
  checked,
  onChange,
  disabled,
  label,
  testId,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  label: string;
  testId?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      data-testid={testId}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cn(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors",
        checked ? "border-primary bg-primary" : "border-subtle bg-canvas",
        disabled && "cursor-not-allowed opacity-50",
      )}
    >
      <span
        className={cn(
          "inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow transition-transform",
          checked ? "translate-x-[18px]" : "translate-x-[2px]",
        )}
      />
    </button>
  );
}

export function SettingsPage() {
  const user = useAuthStore((s) => s.user);
  const version = useAuthStore((s) => s.version);
  const setFlags = useAuthStore((s) => s.setFlags);
  const mode = useThemeStore((s) => s.mode);
  const setMode = useThemeStore((s) => s.setMode);
  const [tab, setTab] = useState<SettingsTab>("provider");
  const [ai, setAi] = useState<AiSettings | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [provider, setProvider] = useState("internal");
  const [endpoint, setEndpoint] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [clearKey, setClearKey] = useState(false);
  const [timeoutSeconds, setTimeoutSeconds] = useState(20);
  const [temperature, setTemperature] = useState(0.1);
  const [maxTokens, setMaxTokens] = useState(400);
  const [prompt, setPrompt] = useState("");
  const [enableAdvisory, setEnableAdvisory] = useState(false);

  const applyAi = (data: AiSettings) => {
    setAi(data);
    setProvider(data.provider);
    setEndpoint(data.endpoint);
    setModel(data.model);
    setApiKey("");
    setClearKey(false);
    setTimeoutSeconds(data.timeout_seconds);
    setTemperature(data.temperature);
    setMaxTokens(data.max_tokens);
    setPrompt(data.system_prompt);
    setEnableAdvisory(data.enable_ai_advisory);
  };

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.settings.getAi();
      applyAi(res.ai);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const canEdit = Boolean(ai?.can_edit);
  const dirty = Boolean(
    ai &&
      (provider !== ai.provider ||
        endpoint !== ai.endpoint ||
        model !== ai.model ||
        apiKey.trim() !== "" ||
        clearKey ||
        Number(timeoutSeconds) !== ai.timeout_seconds ||
        Number(temperature) !== ai.temperature ||
        Number(maxTokens) !== ai.max_tokens ||
        prompt !== ai.system_prompt ||
        enableAdvisory !== ai.enable_ai_advisory),
  );

  const save = async () => {
    if (!ai || !canEdit) return;
    if (enableAdvisory && !endpoint.trim()) {
      setError("Cần nhập Endpoint trước khi bật AI Advisory.");
      return;
    }
    setSaving(true);
    setError(null);
    const payload: AiSettingsUpdate = {
      provider,
      endpoint: endpoint.trim(),
      model: model.trim(),
      timeout_seconds: Number(timeoutSeconds),
      temperature: Number(temperature),
      max_tokens: Number(maxTokens),
      system_prompt: prompt,
      enable_ai_advisory: enableAdvisory,
    };
    if (apiKey.trim()) payload.api_key = apiKey.trim();
    if (clearKey) payload.clear_api_key = true;
    try {
      const res = await api.settings.updateAi(payload);
      applyAi(res.ai);
      setFlags({ enable_ai_advisory: res.ai.enable_ai_advisory, ai_endpoint_configured: res.ai.ai_endpoint_configured });
      toast.success("Đã lưu cài đặt AI", `${PROVIDER_LABELS[res.ai.provider] ?? res.ai.provider}${res.ai.model ? ` · ${res.ai.model}` : ""}`);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div data-testid="settings-page">
      <PageHeader
        title="Cài đặt"
        meta={<span className="text-[11px] text-muted">AI nội bộ &amp; giao diện</span>}
        actions={
          <>
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} disabled={loading || saving}>
              Tải lại
            </Button>
            {canEdit ? (
              <Button
                variant="primary"
                size="sm"
                icon={<Save className="h-3.5 w-3.5" />}
                loading={saving}
                disabled={!dirty}
                onClick={() => void save()}
                data-testid="settings-save"
              >
                Lưu thay đổi
              </Button>
            ) : null}
          </>
        }
      />

      {error ? (
        <div className="mb-4">
          <ErrorBanner title="Lỗi cài đặt" message={error} />
        </div>
      ) : null}

      {loading && !ai ? (
        <LoadingBlock label="Đang tải cài đặt…" />
      ) : ai ? (
        <div className="motion-stagger space-y-4">
          {!canEdit ? <InfoNote>Chỉ Trưởng nhóm VA hoặc Quản trị nền tảng được sửa cài đặt.</InfoNote> : null}

          <SegmentedControl
            variant="tabs"
            items={[
              { id: "provider", label: "Provider AI", testId: "settings-tab-provider" },
              { id: "prompt", label: "Prompt AI", testId: "settings-tab-prompt" },
              { id: "appearance", label: "Giao diện", testId: "settings-tab-appearance" },
            ]}
            active={tab}
            onChange={(id) => setTab(id as SettingsTab)}
            ariaLabel="Cài đặt EVAT"
            testId="settings-tabs"
          />

          {tab === "provider" ? (
            <Card>
              <CardHeader
                title="Provider AI"
                actions={
                  <Badge tone={enableAdvisory ? "pass" : "neutral"}>
                    <Bot className="h-3 w-3" aria-hidden />
                    AI Advisory: {enableAdvisory ? "Bật" : "Tắt"}
                  </Badge>
                }
              />
              <CardBody className="space-y-4">
                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label htmlFor="settings-provider" className="evat-label">
                      Nhà cung cấp
                    </label>
                    <Select
                      id="settings-provider"
                      data-testid="settings-ai-provider"
                      value={provider}
                      onChange={(e) => setProvider(e.target.value)}
                      disabled={!canEdit}
                    >
                      {(ai.providers.length > 0 ? ai.providers : Object.keys(PROVIDER_LABELS)).map((key) => (
                        <option key={key} value={key}>
                          {PROVIDER_LABELS[key] ?? key}
                        </option>
                      ))}
                    </Select>
                  </div>
                  <div>
                    <label htmlFor="settings-model" className="evat-label">
                      Model
                    </label>
                    <input
                      id="settings-model"
                      className="evat-input"
                      data-testid="settings-ai-model"
                      placeholder="vd: evat-internal"
                      value={model}
                      onChange={(e) => setModel(e.target.value)}
                      disabled={!canEdit}
                      maxLength={120}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="settings-endpoint" className="evat-label">
                      Endpoint
                    </label>
                    <input
                      id="settings-endpoint"
                      className="evat-input"
                      data-testid="settings-ai-endpoint"
                      placeholder="vd. llm-noi-bo:8000/v1/chat/completions"
                      value={endpoint}
                      onChange={(e) => setEndpoint(e.target.value)}
                      disabled={!canEdit}
                      maxLength={500}
                    />
                  </div>
                  <div className="sm:col-span-2">
                    <label htmlFor="settings-api-key" className="evat-label">
                      API key
                    </label>
                    <input
                      id="settings-api-key"
                      type="password"
                      autoComplete="new-password"
                      className="evat-input"
                      data-testid="settings-ai-api-key"
                      placeholder={ai.api_key_configured ? "Đã cấu hình — để trống để giữ nguyên" : "Chưa cấu hình"}
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      disabled={!canEdit || clearKey}
                      maxLength={500}
                    />
                    {ai.api_key_configured && canEdit ? (
                      <label className="mt-1.5 inline-flex items-center gap-1.5 text-[11px] text-muted">
                        <input
                          type="checkbox"
                          className="h-3.5 w-3.5 accent-[var(--primary)]"
                          checked={clearKey}
                          onChange={(e) => setClearKey(e.target.checked)}
                          data-testid="settings-ai-clear-key"
                        />
                        Xóa API key đã lưu
                      </label>
                    ) : null}
                  </div>
                </div>

                <div className="grid gap-4 sm:grid-cols-3">
                  <div>
                    <label htmlFor="settings-timeout" className="evat-label">
                      Timeout (giây)
                    </label>
                    <input
                      id="settings-timeout"
                      type="number"
                      className="evat-input"
                      data-testid="settings-ai-timeout"
                      min={1}
                      max={120}
                      step={1}
                      value={timeoutSeconds}
                      onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
                      disabled={!canEdit}
                    />
                  </div>
                  <div>
                    <label htmlFor="settings-temperature" className="evat-label">
                      Temperature
                    </label>
                    <input
                      id="settings-temperature"
                      type="number"
                      className="evat-input"
                      data-testid="settings-ai-temperature"
                      min={0}
                      max={2}
                      step={0.1}
                      value={temperature}
                      onChange={(e) => setTemperature(Number(e.target.value))}
                      disabled={!canEdit}
                    />
                  </div>
                  <div>
                    <label htmlFor="settings-max-tokens" className="evat-label">
                      Max tokens
                    </label>
                    <input
                      id="settings-max-tokens"
                      type="number"
                      className="evat-input"
                      data-testid="settings-ai-max-tokens"
                      min={50}
                      max={4000}
                      step={50}
                      value={maxTokens}
                      onChange={(e) => setMaxTokens(Number(e.target.value))}
                      disabled={!canEdit}
                    />
                  </div>
                </div>

                <div className="flex items-center justify-between gap-3 rounded-lg border border-subtle bg-canvas/40 px-3 py-2.5">
                  <div>
                    <p className="text-[13px] font-medium text-ink">Bật AI Advisory</p>
                    <p className="text-[11px] text-muted">Đầu ra AI luôn ở trạng thái UNVERIFIED.</p>
                  </div>
                  <Toggle
                    checked={enableAdvisory}
                    onChange={setEnableAdvisory}
                    disabled={!canEdit}
                    label="Bật/tắt AI Advisory"
                    testId="settings-ai-enabled"
                  />
                </div>
              </CardBody>
            </Card>
          ) : null}

          {tab === "prompt" ? (
            <Card>
              <CardHeader
                title="Prompt AI"
                actions={
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<RotateCcw className="h-3.5 w-3.5" />}
                    onClick={() => setPrompt(ai.default_system_prompt)}
                    disabled={!canEdit || prompt === ai.default_system_prompt}
                    data-testid="settings-prompt-reset"
                  >
                    Khôi phục mặc định
                  </Button>
                }
              />
              <CardBody className="space-y-3">
                <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted">
                  <span>Biến:</span>
                  {PROMPT_TOKENS.map((token) => (
                    <code key={token} className="rounded bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-ink">
                      {token}
                    </code>
                  ))}
                </div>
                <label htmlFor="settings-prompt" className="sr-only">
                  Prompt AI
                </label>
                <textarea
                  id="settings-prompt"
                  className="evat-input min-h-[260px] resize-y font-mono text-[12px] leading-relaxed"
                  data-testid="settings-ai-prompt"
                  value={prompt}
                  onChange={(e) => setPrompt(e.target.value)}
                  disabled={!canEdit}
                  maxLength={4000}
                />
                <p className="text-right text-[11px] tabular-nums text-muted">{prompt.length}/4000</p>
              </CardBody>
            </Card>
          ) : null}

          {tab === "appearance" ? (
            <div className="grid gap-4 xl:grid-cols-2">
              <Card>
                <CardHeader title="Giao diện" />
                <CardBody>
                  <div className="grid grid-cols-2 gap-3">
                    {(
                      [
                        { id: "light" as const, label: "Sáng", icon: Sun },
                        { id: "dark" as const, label: "Tối", icon: Moon },
                      ]
                    ).map((option) => {
                      const Icon = option.icon;
                      const selected = mode === option.id;
                      return (
                        <button
                          key={option.id}
                          type="button"
                          onClick={() => setMode(option.id)}
                          data-testid={`settings-theme-${option.id}`}
                          aria-pressed={selected}
                          className={cn(
                            "flex h-12 items-center gap-2.5 rounded-lg border px-3 text-left transition-colors",
                            selected ? "border-primary bg-primary/5 text-ink ring-1 ring-primary/25" : "border-subtle bg-canvas/40 text-muted hover:border-primary/40 hover:text-ink",
                          )}
                        >
                          <Icon className="h-4 w-4 shrink-0" aria-hidden />
                          <span className="flex-1 text-[13px] font-medium">{option.label}</span>
                          {selected ? <Check className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden /> : null}
                        </button>
                      );
                    })}
                  </div>
                </CardBody>
              </Card>
              <Card>
                <CardHeader title="Phiên bản" />
                <CardBody>
                  <dl className="grid grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                    <dt className="text-muted">Phiên bản</dt>
                    <dd className="text-right font-mono font-medium text-ink">v{version || "2.3.3"}</dd>
                    <dt className="text-muted">Vai trò</dt>
                    <dd className="text-right font-medium text-ink">{user ? ROLE_LABELS[user.role] : "—"}</dd>
                    <dt className="text-muted">Tenant</dt>
                    <dd className="text-right font-medium text-ink">{user?.tenant_name || "Nội bộ"}</dd>
                    <dt className="text-muted">Cập nhật AI gần nhất</dt>
                    <dd className="text-right font-medium text-ink">{ai.updated_at ? new Date(ai.updated_at).toLocaleString("vi-VN") : "—"}</dd>
                  </dl>
                </CardBody>
              </Card>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
