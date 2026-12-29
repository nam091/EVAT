import { useCallback, useEffect, useMemo, useState } from "react";

import { apiFetch, errorMessage } from "../lib/api";
import type {
  AiEnrichResponse,
  Asset,
  AttackScenario,
  DiagramRisk,
  PostureCheckResponse,
  PostureReplayParams,
  RiskAutoGenerateResponse,
  SimulationResult,
  SimulationRunRequest,
  WhatIfOverrides,
} from "../lib/types";
import { stepDelayMs, usePrefersReducedMotion } from "../lib/simulation/playback";
import { toast } from "../stores/toast";

export interface UseSimulationInput {
  projectId: string;
  assets: Asset[];
  canWrite: boolean;
}

export interface RunSimulationOptions {
  entryAssetId?: string;
  targetAssetId?: string;
  actorMode?: string;
  overrides?: WhatIfOverrides;
  whatIf?: boolean;
}

function hasOverrides(overrides: WhatIfOverrides | null | undefined): boolean {
  if (!overrides) return false;
  return Boolean(
    (overrides.exposure_flags && Object.keys(overrides.exposure_flags).length > 0) ||
      (overrides.controls && Object.keys(overrides.controls).length > 0) ||
      (overrides.patched_finding_ids && overrides.patched_finding_ids.length > 0) ||
      (overrides.mitigated_risk_ids && overrides.mitigated_risk_ids.length > 0),
  );
}

export function useSimulation({ projectId, assets, canWrite }: UseSimulationInput) {
  const reducedMotion = usePrefersReducedMotion();
  const [risks, setRisks] = useState<DiagramRisk[]>([]);
  const [scenarios, setScenarios] = useState<AttackScenario[]>([]);
  const [aiPolicy, setAiPolicy] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [entryAssetId, setEntryAssetId] = useState("");
  const [targetAssetId, setTargetAssetId] = useState("");
  const [actorMode, setActorMode] = useState("COMPROMISED");
  const [scenarioName, setScenarioName] = useState("");
  const [selectedScenarioId, setSelectedScenarioId] = useState("");
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [baseResult, setBaseResult] = useState<SimulationResult | null>(null);
  const [whatIfResult, setWhatIfResult] = useState<SimulationResult | null>(null);
  const [whatIfOverrides, setWhatIfOverrides] = useState<WhatIfOverrides>({});
  const [whatIfOpen, setWhatIfOpen] = useState(false);
  const [currentStepIndex, setCurrentStepIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [highlightStepNo, setHighlightStepNo] = useState<number | null>(null);
  const [posture, setPosture] = useState<PostureCheckResponse | null>(null);
  const [postureLoading, setPostureLoading] = useState(false);
  const [postureOpen, setPostureOpen] = useState(false);

  const loadRisks = useCallback(async () => {
    try {
      const list = await apiFetch<DiagramRisk[]>(`/projects/${projectId}/risks`);
      setRisks(list);
    } catch {
      setRisks([]);
    }
  }, [projectId]);

  const loadScenarios = useCallback(async () => {
    try {
      const list = await apiFetch<AttackScenario[]>(`/projects/${projectId}/simulations/scenarios`);
      setScenarios(list);
    } catch {
      setScenarios([]);
    }
  }, [projectId]);

  useEffect(() => {
    let cancelled = false;
    setRisks([]);
    setScenarios([]);
    setAiPolicy(null);
    setResult(null);
    setBaseResult(null);
    setWhatIfResult(null);
    setWhatIfOverrides({});
    setWhatIfOpen(false);
    setCurrentStepIndex(0);
    setPlaying(false);
    setHighlightStepNo(null);
    setPosture(null);
    setPostureLoading(false);
    setPostureOpen(false);
    setSelectedScenarioId("");
    setScenarioName("");
    setLoading(true);
    (async () => {
      await Promise.all([loadRisks(), loadScenarios()]);
      try {
        const project = await apiFetch<{ ai_policy?: string }>(`/projects/${projectId}`);
        if (!cancelled) setAiPolicy(project.ai_policy ?? null);
      } catch {
        if (!cancelled) setAiPolicy(null);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [projectId, loadRisks, loadScenarios]);

  useEffect(() => {
    if (assets.length === 0) {
      setEntryAssetId("");
      setTargetAssetId("");
      return;
    }
    setEntryAssetId((current) => {
      if (current && assets.some((asset) => asset.asset_id === current)) return current;
      const preferred =
        assets.find((asset) => (asset.zone || "").toUpperCase() === "EXTERNAL") ??
        assets.find((asset) => asset.selectors?.component_type === "people_actor") ??
        assets[0];
      return preferred.asset_id;
    });
    setTargetAssetId((current) => (current && assets.some((asset) => asset.asset_id === current) ? current : ""));
  }, [assets]);

  useEffect(() => {
    if (!playing || !result) return;
    if (currentStepIndex >= result.steps.length - 1) {
      setPlaying(false);
      return;
    }
    const timer = window.setTimeout(
      () => setCurrentStepIndex((index) => Math.min(index + 1, result.steps.length - 1)),
      stepDelayMs(speed, reducedMotion),
    );
    return () => window.clearTimeout(timer);
  }, [playing, result, currentStepIndex, speed, reducedMotion]);

  const autoGenerate = useCallback(async (): Promise<RiskAutoGenerateResponse | null> => {
    setBusy("auto-generate");
    try {
      const response = await apiFetch<RiskAutoGenerateResponse>(`/projects/${projectId}/risks/auto-generate`, { method: "POST" });
      setRisks(response.risks);
      toast("success", `Đã tự sinh rủi ro — ${response.created} mới`);
      return response;
    } catch (err) {
      toast("error", "Tự sinh rủi ro thất bại", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  }, [projectId]);

  const aiEnrich = useCallback(async (): Promise<AiEnrichResponse | null> => {
    setBusy("ai-enrich");
    try {
      const response = await apiFetch<AiEnrichResponse>(`/projects/${projectId}/risks/ai-enrich`, { method: "POST" });
      await loadRisks();
      toast("success", "AI gợi ý hoàn tất", `${response.created} gợi ý mới · ${response.skipped} bỏ qua · ${response.dropped} loại bỏ`);
      return response;
    } catch (err) {
      toast("error", "AI gợi ý thất bại", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  }, [projectId, loadRisks]);

  const updateRisk = useCallback(
    async (riskId: string, patch: Partial<DiagramRisk>) => {
      setBusy(`risk-${riskId}`);
      try {
        await apiFetch<DiagramRisk>(`/projects/${projectId}/risks/${riskId}`, { method: "PATCH", body: JSON.stringify(patch) });
        await loadRisks();
      } catch (err) {
        toast("error", "Không cập nhật được rủi ro", errorMessage(err));
      } finally {
        setBusy(null);
      }
    },
    [projectId, loadRisks],
  );

  const createRisk = useCallback(
    async (payload: Record<string, unknown>) => {
      setBusy("risk-create");
      try {
        await apiFetch<DiagramRisk>(`/projects/${projectId}/risks`, { method: "POST", body: JSON.stringify(payload) });
        await loadRisks();
      } catch (err) {
        toast("error", "Không thêm được rủi ro", errorMessage(err));
      } finally {
        setBusy(null);
      }
    },
    [projectId, loadRisks],
  );

  const deleteRisk = useCallback(
    async (riskId: string) => {
      setBusy(`risk-${riskId}`);
      try {
        await apiFetch(`/projects/${projectId}/risks/${riskId}`, { method: "DELETE" });
        await loadRisks();
      } catch (err) {
        toast("error", "Không xóa được rủi ro", errorMessage(err));
      } finally {
        setBusy(null);
      }
    },
    [projectId, loadRisks],
  );

  const runSimulation = useCallback(
    async (options: RunSimulationOptions = {}) => {
      const entry = options.entryAssetId ?? entryAssetId;
      if (!entry) {
        toast("error", "Thiếu điểm bắt đầu", "Chọn asset bắt đầu mô phỏng.");
        return null;
      }
      const target = options.targetAssetId ?? targetAssetId;
      const actor = options.actorMode ?? actorMode;
      const overrides = options.overrides ?? whatIfOverrides;
      const isWhatIf = options.whatIf === true;
      const body: SimulationRunRequest = {
        entry_asset_id: entry,
        target_asset_id: target || null,
        actor_mode: actor || null,
        what_if_overrides: isWhatIf && hasOverrides(overrides) ? overrides : null,
      };
      setBusy(isWhatIf ? "what-if" : "run");
      try {
        const response = await apiFetch<SimulationResult>(`/projects/${projectId}/simulations/run`, {
          method: "POST",
          body: JSON.stringify(body),
        });
        setResult(response);
        setHighlightStepNo(null);
        if (isWhatIf) {
          setWhatIfResult(response);
          setWhatIfOverrides(overrides);
          setWhatIfOpen(true);
          setCurrentStepIndex(Math.max(0, response.steps.length - 1));
          setPlaying(false);
        } else {
          setBaseResult(response);
          setWhatIfResult(null);
          setWhatIfOpen(false);
          setCurrentStepIndex(0);
          setPlaying(response.steps.length > 1);
        }
        return response;
      } catch (err) {
        toast("error", isWhatIf ? "Chạy What-if thất bại" : "Chạy mô phỏng thất bại", errorMessage(err));
        return null;
      } finally {
        setBusy(null);
      }
    },
    [projectId, entryAssetId, targetAssetId, actorMode, whatIfOverrides],
  );

  const runWhatIf = useCallback(
    async (overrides: WhatIfOverrides) => {
      setWhatIfOverrides(overrides);
      return runSimulation({ overrides, whatIf: true });
    },
    [runSimulation],
  );

  const runPostureCheck = useCallback(async (): Promise<PostureCheckResponse | null> => {
    setPostureLoading(true);
    try {
      const response = await apiFetch<PostureCheckResponse>(`/projects/${projectId}/simulations/posture-check`, { method: "POST" });
      setPosture(response);
      return response;
    } catch (err) {
      toast("error", "Kiểm tra chuẩn thất bại", errorMessage(err));
      return null;
    } finally {
      setPostureLoading(false);
    }
  }, [projectId]);

  const openPostureCheck = useCallback(() => {
    setPostureOpen(true);
    void runPostureCheck();
  }, [runPostureCheck]);

  const replayPlaybook = useCallback(
    async (params: PostureReplayParams) => {
      if (!params?.entry_asset_id) return null;
      setEntryAssetId(params.entry_asset_id);
      setTargetAssetId(params.target_asset_id ?? "");
      setActorMode(params.actor_mode ?? "COMPROMISED");
      setPostureOpen(false);
      return runSimulation({
        entryAssetId: params.entry_asset_id,
        targetAssetId: params.target_asset_id ?? "",
        actorMode: params.actor_mode ?? "COMPROMISED",
        whatIf: false,
      });
    },
    [runSimulation],
  );

  const saveScenario = useCallback(async (): Promise<AttackScenario | null> => {
    if (!scenarioName.trim()) {
      toast("error", "Thiếu tên kịch bản", "Nhập tên kịch bản trước khi lưu.");
      return null;
    }
    if (!entryAssetId) {
      toast("error", "Thiếu điểm bắt đầu", "Chọn asset bắt đầu mô phỏng.");
      return null;
    }
    setBusy("scenario-save");
    try {
      const scenario = await apiFetch<AttackScenario>(`/projects/${projectId}/simulations/scenarios`, {
        method: "POST",
        body: JSON.stringify({
          name: scenarioName.trim(),
          entry_asset_id: entryAssetId,
          target_asset_id: targetAssetId || null,
          actor_mode: actorMode || null,
        }),
      });
      setScenarios((current) => [...current, scenario]);
      setSelectedScenarioId(scenario.scenario_id);
      setScenarioName("");
      toast("success", "Đã lưu kịch bản", scenario.name);
      return scenario;
    } catch (err) {
      toast("error", "Không lưu được kịch bản", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  }, [projectId, scenarioName, entryAssetId, targetAssetId, actorMode]);

  const deleteScenario = useCallback(
    async (scenarioId: string) => {
      setBusy("scenario-delete");
      try {
        await apiFetch(`/projects/${projectId}/simulations/scenarios/${scenarioId}`, { method: "DELETE" });
        setScenarios((current) => current.filter((item) => item.scenario_id !== scenarioId));
        if (selectedScenarioId === scenarioId) setSelectedScenarioId("");
        toast("success", "Đã xóa kịch bản", "");
      } catch (err) {
        toast("error", "Không xóa được kịch bản", errorMessage(err));
      } finally {
        setBusy(null);
      }
    },
    [projectId, selectedScenarioId],
  );

  const runScenario = useCallback(
    async (scenario: AttackScenario) => {
      setSelectedScenarioId(scenario.scenario_id);
      setEntryAssetId(scenario.entry_asset_id);
      setTargetAssetId(scenario.target_asset_id ?? "");
      setActorMode(scenario.actor_mode ?? "COMPROMISED");
      setScenarioName(scenario.name);
      return runSimulation({
        entryAssetId: scenario.entry_asset_id,
        targetAssetId: scenario.target_asset_id ?? "",
        actorMode: scenario.actor_mode ?? "COMPROMISED",
        whatIf: false,
      });
    },
    [runSimulation],
  );

  const selectStep = useCallback(
    (index: number) => {
      if (!result) return;
      const clamped = Math.max(0, Math.min(index, result.steps.length - 1));
      setCurrentStepIndex(clamped);
      setPlaying(false);
      setHighlightStepNo(result.steps[clamped]?.step_no ?? null);
    },
    [result],
  );

  const nextStep = useCallback(() => {
    if (!result) return;
    setPlaying(false);
    setCurrentStepIndex((index) => Math.min(index + 1, result.steps.length - 1));
  }, [result]);

  const resetSimulation = useCallback(() => {
    setPlaying(false);
    setResult(null);
    setBaseResult(null);
    setWhatIfResult(null);
    setWhatIfOverrides({});
    setWhatIfOpen(false);
    setCurrentStepIndex(0);
    setHighlightStepNo(null);
  }, []);

  const currentStep = result?.steps[currentStepIndex] ?? null;
  const visibleSteps = useMemo(() => (result ? result.steps.slice(0, currentStepIndex + 1) : []), [result, currentStepIndex]);

  return {
    risks,
    scenarios,
    aiPolicy,
    loading,
    busy,
    canWrite,
    entryAssetId,
    setEntryAssetId,
    targetAssetId,
    setTargetAssetId,
    actorMode,
    setActorMode,
    scenarioName,
    setScenarioName,
    selectedScenarioId,
    setSelectedScenarioId,
    result,
    baseResult,
    whatIfResult,
    whatIfOverrides,
    whatIfOpen,
    setWhatIfOpen,
    currentStepIndex,
    currentStep,
    visibleSteps,
    playing,
    setPlaying,
    speed,
    setSpeed,
    highlightStepNo,
    setHighlightStepNo,
    posture,
    postureLoading,
    postureOpen,
    setPostureOpen,
    runPostureCheck,
    openPostureCheck,
    replayPlaybook,
    loadRisks,
    loadScenarios,
    autoGenerate,
    aiEnrich,
    updateRisk,
    createRisk,
    deleteRisk,
    runSimulation,
    runWhatIf,
    saveScenario,
    deleteScenario,
    runScenario,
    selectStep,
    nextStep,
    resetSimulation,
  };
}

export type SimulationController = ReturnType<typeof useSimulation>;
