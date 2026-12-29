import { useEffect, useRef, useState } from "react";
import {
  ClipboardCheck,
  MoreHorizontal,
  PanelRightClose,
  PanelRightOpen,
  Pause,
  Play,
  RotateCcw,
  Save,
  ShieldAlert,
  SkipForward,
  Sparkles,
  Trash2,
  X,
} from "lucide-react";

import { Button } from "../../ui";
import { ACTOR_MODE_LABELS, componentTypeForAsset } from "../../../lib/diagram";
import type { Asset } from "../../../lib/types";
import type { SimulationController } from "../../../hooks/useSimulation";
import { useAnimatedPresence } from "../../../hooks/useAnimatedPresence";

export interface SimulationToolbarProps {
  controller: SimulationController;
  assets: Asset[];
  canWrite: boolean;
  focusMode?: boolean;
  inspectorOpen?: boolean;
  onToggleInspector?: () => void;
  onExitFocus?: () => void;
}

function ToolbarSelect({
  label,
  value,
  testId,
  onChange,
  options,
  disabled,
  light = false,
}: {
  label: string;
  value: string;
  testId: string;
  onChange: (value: string) => void;
  options: { value: string; label: string }[];
  disabled?: boolean;
  light?: boolean;
}) {
  return (
    <label className="inline-flex min-w-0 items-center gap-1 text-[11px] font-medium text-muted">
      <span className="whitespace-nowrap">{label}:</span>
      <select
        value={value}
        disabled={disabled}
        data-testid={testId}
        onChange={(event) => onChange(event.target.value)}
        className={`h-7 max-w-[180px] min-w-0 rounded-md border px-2 text-[11.5px] disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
          light ? "border-slate-200 bg-white text-slate-700" : "border-subtle bg-surface text-ink"
        }`}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

const MENU_ITEM_CLASS =
  "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

export function SimulationToolbar({
  controller,
  assets,
  canWrite,
  focusMode = false,
  inspectorOpen = false,
  onToggleInspector,
  onExitFocus,
}: SimulationToolbarProps) {
  const {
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
    scenarios,
    result,
    currentStepIndex,
    playing,
    setPlaying,
    speed,
    setSpeed,
    busy,
    autoGenerate,
    runSimulation,
    runScenario,
    saveScenario,
    deleteScenario,
    nextStep,
    resetSimulation,
    setWhatIfOpen,
    whatIfOverrides,
    postureLoading,
    openPostureCheck,
  } = controller;

  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const presence = useAnimatedPresence(menuOpen, { duration: 140, exitDuration: 140 });

  useEffect(() => {
    if (!menuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) setMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  const assetOptions = assets.map((asset) => ({ value: asset.asset_id, label: asset.asset_key }));
  const entryAsset = assets.find((asset) => asset.asset_id === entryAssetId) ?? null;
  const entryIsPeople = entryAsset ? componentTypeForAsset(entryAsset) === "people_actor" : false;
  const selectedScenario = scenarios.find((scenario) => scenario.scenario_id === selectedScenarioId) ?? null;
  const atEnd = result ? currentStepIndex >= result.steps.length - 1 : false;
  const runLabel = playing ? "Tạm dừng" : result && !atEnd ? "Tiếp tục" : result && atEnd ? "Chạy lại" : "Chạy";
  const hasWhatIf = Boolean(
    (whatIfOverrides.exposure_flags && Object.keys(whatIfOverrides.exposure_flags).length > 0) ||
      (whatIfOverrides.controls && Object.keys(whatIfOverrides.controls).length > 0) ||
      (whatIfOverrides.patched_finding_ids && whatIfOverrides.patched_finding_ids.length > 0) ||
      (whatIfOverrides.mitigated_risk_ids && whatIfOverrides.mitigated_risk_ids.length > 0),
  );

  const runMenuAction = (action: () => void) => {
    setMenuOpen(false);
    action();
  };

  const menuPanel = (
    <div
      role="menu"
      data-testid="sim-more-panel"
      data-state={presence.visible ? "open" : "closed"}
      className="dropdown-panel absolute right-0 top-full z-50 mt-1 w-72 space-y-2 rounded-md border border-subtle bg-surface p-2 shadow-lg"
    >
      {focusMode ? (
        <>
          <button
            type="button"
            role="menuitem"
            data-testid="sim-posture-check"
            disabled={postureLoading}
            onClick={() => runMenuAction(openPostureCheck)}
            className={MENU_ITEM_CLASS}
          >
            <ClipboardCheck size={14} strokeWidth={1.75} /> Kiểm tra chuẩn
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="sim-what-if-toggle"
            onClick={() => runMenuAction(() => setWhatIfOpen(true))}
            className={MENU_ITEM_CLASS}
          >
            <ShieldAlert size={14} strokeWidth={1.75} /> What-if{hasWhatIf ? " (đang bật)" : ""}
          </button>
          <button
            type="button"
            role="menuitem"
            data-testid="sim-inspector-toggle"
            onClick={() => runMenuAction(() => onToggleInspector?.())}
            className={MENU_ITEM_CLASS}
          >
            {inspectorOpen ? <PanelRightClose size={14} strokeWidth={1.75} /> : <PanelRightOpen size={14} strokeWidth={1.75} />}
            {inspectorOpen ? "Đóng Inspector" : "Mở Inspector"}
          </button>
          <div className="my-1 border-t border-subtle" />
        </>
      ) : null}

      <button
        type="button"
        role="menuitem"
        data-testid="sim-auto-generate"
        disabled={!canWrite || busy === "auto-generate"}
        onClick={() => runMenuAction(() => void autoGenerate())}
        className={MENU_ITEM_CLASS}
      >
        <Sparkles size={14} strokeWidth={1.75} /> Tự sinh rủi ro
      </button>

      <div className="border-t border-subtle pt-2">
        <p className="mb-1 text-badge font-semibold uppercase tracking-wide text-muted">Kịch bản đã lưu</p>
        <select
          value={selectedScenarioId}
          data-testid="sim-scenario-select"
          onChange={(event) => {
            const value = event.target.value;
            setSelectedScenarioId(value);
            const scenario = scenarios.find((item) => item.scenario_id === value);
            if (scenario) {
              setEntryAssetId(scenario.entry_asset_id);
              setTargetAssetId(scenario.target_asset_id ?? "");
              setActorMode(scenario.actor_mode ?? "COMPROMISED");
              setScenarioName(scenario.name);
            }
          }}
          className="w-full rounded-md border border-subtle bg-surface px-2 py-1 text-[11.5px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          {[{ value: "", label: scenarios.length > 0 ? "Chọn kịch bản…" : "Chưa có kịch bản" }, ...scenarios.map((scenario) => ({ value: scenario.scenario_id, label: scenario.name }))].map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
        {selectedScenario ? (
          <div className="mt-1.5 flex items-center gap-1">
            <Button
              size="sm"
              variant="secondary"
              data-testid="sim-run-scenario"
              icon={<Play size={13} strokeWidth={1.75} />}
              onClick={() => runMenuAction(() => void runScenario(selectedScenario))}
            >
              Chạy kịch bản
            </Button>
            {canWrite ? (
              <Button
                size="sm"
                variant="secondary"
                data-testid="sim-delete-scenario"
                aria-label="Xóa kịch bản"
                title="Xóa kịch bản"
                icon={<Trash2 size={13} strokeWidth={1.75} />}
                onClick={() => void deleteScenario(selectedScenario.scenario_id)}
              />
            ) : null}
          </div>
        ) : null}
      </div>

      {result ? (
        <div className="flex items-center gap-1 border-t border-subtle pt-2" data-testid="sim-playback-controls">
          <Button
            size="sm"
            variant="secondary"
            data-testid="sim-next"
            disabled={atEnd}
            icon={<SkipForward size={13} strokeWidth={1.75} />}
            onClick={() => runMenuAction(nextStep)}
          >
            Bước tiếp
          </Button>
          <Button
            size="sm"
            variant="secondary"
            data-testid="sim-reset"
            icon={<RotateCcw size={13} strokeWidth={1.75} />}
            onClick={() => runMenuAction(resetSimulation)}
          >
            Đặt lại
          </Button>
        </div>
      ) : null}

      <div className="space-y-1 border-t border-subtle pt-2">
        <p className="text-badge font-semibold uppercase tracking-wide text-muted">Lưu kịch bản mới</p>
        <div className="flex items-center gap-1">
          <input
            value={scenarioName}
            disabled={!canWrite}
            data-testid="sim-scenario-name"
            onChange={(event) => setScenarioName(event.target.value)}
            placeholder="Ví dụ: Khách hàng → DB trọng yếu"
            className="min-w-0 flex-1 rounded-md border border-subtle bg-surface px-2 py-1 text-[11.5px] text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
          <Button
            size="sm"
            variant="secondary"
            data-testid="sim-save-scenario"
            disabled={!canWrite || busy === "scenario-save"}
            loading={busy === "scenario-save"}
            aria-label="Lưu kịch bản"
            title="Lưu kịch bản"
            icon={<Save size={13} strokeWidth={1.75} />}
            onClick={async () => {
              const saved = await saveScenario();
              if (saved) setMenuOpen(false);
            }}
          />
        </div>
      </div>

      <div className="border-t border-subtle pt-2">
        <ToolbarSelect
          label="Tốc độ"
          value={String(speed)}
          testId="sim-speed"
          onChange={(value) => setSpeed(Number(value))}
          options={[
            { value: "0.5", label: "0.5x" },
            { value: "1", label: "1x" },
            { value: "2", label: "2x" },
          ]}
        />
      </div>

      {entryIsPeople ? (
        <div className="border-t border-subtle pt-2">
          <ToolbarSelect
            label="Tác nhân"
            value={actorMode}
            testId="sim-actor-select"
            onChange={setActorMode}
            options={Object.entries(ACTOR_MODE_LABELS).map(([value, label]) => ({ value, label }))}
          />
        </div>
      ) : null}
    </div>
  );

  if (focusMode) {
    return (
      <div
        data-testid="simulation-focus-bar"
        className="absolute left-1/2 top-3 z-50 flex -translate-x-1/2 items-center gap-1.5 rounded-full border border-slate-200 bg-white px-2 py-1.5 text-slate-900 shadow-lg"
      >
        <ToolbarSelect
          label="Từ"
          value={entryAssetId}
          testId="sim-entry-select"
          onChange={setEntryAssetId}
          options={assetOptions.length > 0 ? assetOptions : [{ value: "", label: "Chưa có asset" }]}
          light
        />
        <ToolbarSelect
          label="Đích"
          value={targetAssetId}
          testId="sim-target-select"
          onChange={setTargetAssetId}
          options={[{ value: "", label: "Tất cả đích" }, ...assetOptions]}
          light
        />
        <Button
          size="sm"
          variant="primary"
          data-testid="sim-run"
          loading={busy === "run"}
          icon={playing ? <Pause size={13} strokeWidth={1.75} /> : <Play size={13} strokeWidth={1.75} />}
          onClick={() => {
            if (playing) {
              setPlaying(false);
            } else if (result && !atEnd) {
              setPlaying(true);
            } else {
              void runSimulation();
            }
          }}
          className="h-7 rounded-full px-2.5"
        >
          {runLabel}
        </Button>
        <div className="relative" ref={menuRef}>
          <button
            type="button"
            data-testid="sim-more-menu"
            aria-label="Tùy chọn mô phỏng"
            title="Tùy chọn mô phỏng"
            aria-haspopup="menu"
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((value) => !value)}
            className="inline-flex h-7 w-7 items-center justify-center rounded-full text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            <MoreHorizontal size={15} strokeWidth={1.75} />
          </button>
          {menuOpen || presence.mounted ? menuPanel : null}
        </div>
        <button
          type="button"
          data-testid="focus-exit"
          aria-label="Thoát toàn màn hình (Esc)"
          title="Thoát · Esc"
          onClick={onExitFocus}
          className="inline-flex h-7 w-7 items-center justify-center rounded-full text-slate-600 transition-colors hover:bg-slate-100 hover:text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <X size={15} strokeWidth={1.75} />
        </button>
      </div>
    );
  }

  return (
    <div
      className="flex h-10 shrink-0 flex-nowrap items-center gap-2 border-b border-subtle bg-surface px-3"
      data-testid="simulation-toolbar"
    >
      <ToolbarSelect
        label="Từ"
        value={entryAssetId}
        testId="sim-entry-select"
        onChange={setEntryAssetId}
        options={assetOptions.length > 0 ? assetOptions : [{ value: "", label: "Chưa có asset" }]}
      />
      <ToolbarSelect
        label="Đích"
        value={targetAssetId}
        testId="sim-target-select"
        onChange={setTargetAssetId}
        options={[{ value: "", label: "Tất cả đích" }, ...assetOptions]}
      />

      <Button
        size="sm"
        variant="primary"
        data-testid="sim-run"
        loading={busy === "run"}
        icon={playing ? <Pause size={13} strokeWidth={1.75} /> : <Play size={13} strokeWidth={1.75} />}
        onClick={() => {
          if (playing) {
            setPlaying(false);
          } else if (result && !atEnd) {
            setPlaying(true);
          } else {
            void runSimulation();
          }
        }}
      >
        {runLabel}
      </Button>

      <Button
        size="sm"
        variant="secondary"
        data-testid="sim-posture-check"
        loading={postureLoading}
        icon={<ClipboardCheck size={13} strokeWidth={1.75} />}
        onClick={openPostureCheck}
      >
        Kiểm tra chuẩn
      </Button>
      <Button
        size="sm"
        variant="secondary"
        data-testid="sim-what-if-toggle"
        title={hasWhatIf ? "What-if đang có kiểm soát giả định" : "Thử nghiệm What-if"}
        icon={<ShieldAlert size={13} strokeWidth={1.75} />}
        onClick={() => setWhatIfOpen(true)}
      >
        What-if
      </Button>

      <div className="relative ml-auto" ref={menuRef}>
        <Button
          size="sm"
          variant="secondary"
          data-testid="sim-more-menu"
          aria-label="Tùy chọn mô phỏng"
          title="Tùy chọn mô phỏng"
          aria-haspopup="menu"
          aria-expanded={menuOpen}
          icon={<MoreHorizontal size={15} strokeWidth={1.75} />}
          onClick={() => setMenuOpen((value) => !value)}
        />
        {menuOpen || presence.mounted ? menuPanel : null}
      </div>
    </div>
  );
}
