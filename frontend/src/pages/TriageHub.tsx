import { useCallback, useEffect, useRef, useState } from "react";
import { Play, RefreshCw, Sparkles } from "lucide-react";

import { Button, MoreMenu, Tabs } from "../components/ui";
import { useIngestJobs } from "../contexts/IngestJobContext";
import { useAuthStore } from "../stores/auth";
import { useProjectStore } from "../stores/project";
import { useTriageStore } from "../stores/triage";
import { AiAdvisoryPanel, type AiAdvisoryPanelHandle } from "./AiAdvisory";
import { ComodelingQAPanel, type ComodelingQAPanelHandle } from "./ComodelingQA";
import { UnmappedQueuePanel, type UnmappedQueuePanelHandle } from "./UnmappedQueue";

export type TriageTab = "questions" | "unmapped" | "ai";

export function TriageHub({ projectId, initialTab = "questions" }: { projectId: string; initialTab?: TriageTab }) {
  const me = useAuthStore((state) => state.me);
  const project = useProjectStore((state) => state.projects.find((p) => p.project_id === projectId));
  const aiEnabled = (project?.ai_policy ?? "DISABLED") === "CLOUD_ZDR";
  const canUseAi = me?.role === "VA_LEAD" || me?.role === "VA_ENGINEER";
  const canWrite = me?.permissions.write_project_data === true;

  const ingestVersion = useIngestJobs().refreshVersion[projectId] ?? 0;
  const counts = useTriageStore((state) => state.counts);
  const setCounts = useTriageStore((state) => state.setCounts);
  const refreshCounts = useTriageStore((state) => state.refresh);

  const [activeTab, setActiveTab] = useState<TriageTab>(initialTab === "ai" && !canUseAi ? "questions" : initialTab);
  const [busy, setBusy] = useState<string | null>(null);
  const qaRef = useRef<ComodelingQAPanelHandle>(null);
  const unmappedRef = useRef<UnmappedQueuePanelHandle>(null);
  const aiRef = useRef<AiAdvisoryPanelHandle>(null);

  useEffect(() => {
    const next = initialTab === "ai" && !canUseAi ? "questions" : initialTab;
    setActiveTab(next);
  }, [initialTab, canUseAi]);

  useEffect(() => {
    void refreshCounts(projectId, me?.role, aiEnabled);
  }, [projectId, me?.role, aiEnabled, refreshCounts]);

  useEffect(() => {
    if (ingestVersion === 0) return;
    void refreshCounts(projectId, me?.role, aiEnabled);
    if (activeTab === "questions") void qaRef.current?.reload();
    else if (activeTab === "unmapped") void unmappedRef.current?.reload();
    else if (activeTab === "ai") void aiRef.current?.reload();
  }, [ingestVersion]);

  const handleQuestionsCount = useCallback((count: number) => setCounts({ questions: count }), [setCounts]);
  const handleUnmappedCount = useCallback((count: number) => setCounts({ unmapped: count }), [setCounts]);
  const handleAiCount = useCallback((count: number) => setCounts({ ai: count }), [setCounts]);

  const handleRefresh = async () => {
    setBusy("refresh");
    try {
      await refreshCounts(projectId, me?.role, aiEnabled);
      if (activeTab === "questions") await qaRef.current?.reload();
      else if (activeTab === "unmapped") await unmappedRef.current?.reload();
      else if (activeTab === "ai") await aiRef.current?.reload();
    } finally {
      setBusy(null);
    }
  };

  const handleRunRule = async () => {
    setBusy("rule");
    try {
      await qaRef.current?.runEvaluate();
    } finally {
      setBusy(null);
    }
  };

  const tabs = [
    { value: "questions", label: "Câu hỏi xác minh", badge: counts.questions },
    { value: "unmapped", label: "VA chưa khớp", badge: counts.unmapped },
    ...(canUseAi ? [{ value: "ai", label: "Đề xuất AI", badge: counts.ai }] : []),
  ];

  return (
    <div className="space-y-4" data-testid="triage-hub">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-[22px] font-semibold">Hàng đợi xử lý</h1>
        <div className="flex items-center gap-2">
          {activeTab === "questions" ? (
            <Button
              size="sm"
              variant="primary"
              data-testid="triage-run-rule"
              loading={busy === "rule"}
              disabled={!canWrite}
              icon={<Play size={14} strokeWidth={1.75} />}
              onClick={() => void handleRunRule()}
            >
              Chạy lại Rule
            </Button>
          ) : null}
          {activeTab === "ai" && canUseAi ? (
            <Button
              size="sm"
              variant="primary"
              data-testid="ai-open-preview"
              disabled={!aiEnabled}
              icon={<Sparkles size={14} strokeWidth={1.75} />}
              onClick={() => aiRef.current?.openPreview()}
            >
              Phân tích AI
            </Button>
          ) : null}
          <MoreMenu
            testId="triage-more-menu"
            panelTestId="triage-more-panel"
            items={[
              {
                key: "refresh",
                label: "Làm mới",
                icon: <RefreshCw size={14} strokeWidth={1.75} />,
                testId: "triage-refresh",
                loading: busy === "refresh",
                onClick: () => void handleRefresh(),
              },
            ]}
          />
        </div>
      </div>

      <Tabs items={tabs} value={activeTab} onChange={(value) => setActiveTab(value as TriageTab)} />

      <div key={activeTab} className="tab-panel-enter">
        {activeTab === "questions" ? (
          <ComodelingQAPanel ref={qaRef} projectId={projectId} onCounts={handleQuestionsCount} />
        ) : null}
        {activeTab === "unmapped" ? (
          <UnmappedQueuePanel ref={unmappedRef} projectId={projectId} onCounts={handleUnmappedCount} />
        ) : null}
        {activeTab === "ai" && canUseAi ? (
          <AiAdvisoryPanel ref={aiRef} projectId={projectId} onCounts={handleAiCount} />
        ) : null}
      </div>
    </div>
  );
}
