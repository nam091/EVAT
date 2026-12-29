import { forwardRef, useCallback, useEffect, useImperativeHandle, useState } from "react";
import { CheckCircle2, HelpCircle } from "lucide-react";

import { Badge, Button, Card, CardBody, CardHeader, DataTable, MoreMenu, type Column } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import type { Flow, PassedControl, Question } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

const STATES = ["UNKNOWN", "VERIFIED_TRUE", "VERIFIED_FALSE"] as const;

const STATE_TONE: Record<string, "neutral" | "pass" | "high"> = {
  UNKNOWN: "neutral",
  VERIFIED_TRUE: "pass",
  VERIFIED_FALSE: "high",
};

interface QuestionsResponse {
  questions: Question[];
  passed_controls: PassedControl[];
}

interface EvaluateResponse {
  findings: { created: number; updated: number; unchanged: number };
  questions: Question[];
  passed_controls: PassedControl[];
}

export interface ComodelingQAPanelHandle {
  runEvaluate: () => Promise<void>;
  reload: () => Promise<void>;
}

export const ComodelingQAPanel = forwardRef<
  ComodelingQAPanelHandle,
  { projectId: string; onCounts?: (count: number) => void }
>(function ComodelingQAPanel({ projectId, onCounts }, ref) {
  const me = useAuthStore((state) => state.me);
  const [questions, setQuestions] = useState<Question[]>([]);
  const [passedControls, setPassedControls] = useState<PassedControl[]>([]);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyKey, setBusyKey] = useState<string | null>(null);

  const canAnswer = me ? ["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"].includes(me.role) : false;

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [questionsRes, flowList] = await Promise.all([
        apiFetch<QuestionsResponse>(`/projects/${projectId}/questions`),
        apiFetch<Flow[]>(`/projects/${projectId}/flows`),
      ]);
      setQuestions(questionsRes.questions);
      setPassedControls(questionsRes.passed_controls);
      setFlows(flowList);
      onCounts?.(questionsRes.questions.length);
    } catch (err) {
      toast("error", "Không tải được câu hỏi xác minh", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [projectId, onCounts]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleEvaluate = useCallback(async () => {
    try {
      const result = await apiFetch<EvaluateResponse>(`/projects/${projectId}/rules/evaluate`, { method: "POST" });
      toast(
        "success",
        "Đã chạy lại Rule Engine",
        `+${result.findings.created} finding mới · ${result.findings.updated} cập nhật · ${result.questions.length} câu hỏi`,
      );
      await load();
    } catch (err) {
      toast("error", "Không chạy được Rule Engine", errorMessage(err));
    } finally {
    }
  }, [projectId, load]);

  useImperativeHandle(ref, () => ({ runEvaluate: handleEvaluate, reload: load }), [handleEvaluate, load]);

  const handleAnswer = async (question: Question, value: string) => {
    const flow = flows.find((item) => item.flow_key === question.flow_key);
    if (!flow) {
      toast("error", "Không tìm thấy flow", `flow_key=${question.flow_key} chưa có trong registry`);
      return;
    }
    const key = `${question.rule_id}-${question.flow_key}-${question.verification_field}`;
    setBusyKey(key);
    try {
      await apiFetch(`/projects/${projectId}/flows/${flow.flow_id}/verification`, {
        method: "PATCH",
        body: JSON.stringify({ [question.verification_field]: value }),
      });
      toast("success", "Đã cập nhật câu trả lời", `${question.flow_key} · ${question.verification_field} = ${value}`);
      await load();
    } catch (err) {
      toast("error", "Không cập nhật được câu trả lời", errorMessage(err));
    } finally {
      setBusyKey(null);
    }
  };

  const passedColumns: Column<PassedControl>[] = [
    { key: "rule_id", header: "Rule", mono: true, className: "whitespace-nowrap" },
    { key: "target_key", header: "Target", mono: true, className: "whitespace-nowrap" },
    { key: "verification_field", header: "Trường kiểm chứng", mono: true, className: "whitespace-nowrap" },
    { key: "source", header: "Nguồn xác nhận", className: "whitespace-nowrap" },
  ];

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader title="Câu hỏi xác minh" subtitle={`${questions.length} câu hỏi chờ xác nhận`} />
        <CardBody className="space-y-3">
          {loading ? <p className="text-body text-muted">Đang tải…</p> : null}
          {!loading && questions.length === 0 ? (
            <p className="flex items-center gap-1.5 text-body text-muted">
              <CheckCircle2 size={15} strokeWidth={1.75} className="text-pass" /> Không còn câu hỏi chờ xác minh.
            </p>
          ) : null}
          {questions.map((question) => {
            const key = `${question.rule_id}-${question.flow_key}-${question.verification_field}`;
            return (
              <article key={key} data-testid="question-card" className="rounded-card border border-subtle p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone="primary">{question.rule_id}</Badge>
                  <span className="font-mono text-[12px]">{question.flow_key}</span>
                  <span className="text-badge text-muted">owner: {question.owner_team}</span>
                  <span className="font-mono text-[11px] text-muted">{question.verification_field}</span>
                  <Badge tone={STATE_TONE[question.current_state] ?? "neutral"}>{question.current_state}</Badge>
                  <Badge tone="medium">nếu FALSE: {question.if_false_severity}</Badge>
                </div>
                <p className="mt-2 flex items-start gap-1.5 text-body">
                  <HelpCircle size={15} strokeWidth={1.75} className="mt-0.5 shrink-0 text-muted" />
                  {question.question_for_dev}
                </p>
                {canAnswer ? (
                  <div className="mt-2 flex items-center gap-1.5" role="group" aria-label="Cập nhật trạng thái kiểm chứng">
                    <Button
                      size="sm"
                      variant={question.current_state === "VERIFIED_TRUE" ? "secondary" : "primary"}
                      data-testid="question-confirm-true"
                      loading={busyKey === key}
                      onClick={() => void handleAnswer(question, "VERIFIED_TRUE")}
                    >
                      Xác nhận TRUE
                    </Button>
                    <MoreMenu
                      testId={`question-more-${question.rule_id}-${question.flow_key}`}
                      panelTestId={`question-more-panel-${question.rule_id}-${question.flow_key}`}
                      items={STATES.filter((state) => state !== "VERIFIED_TRUE").map((state) => ({
                        key: state,
                        label: state === "VERIFIED_FALSE" ? "Xác nhận FALSE" : "Đặt lại UNKNOWN",
                        testId: `question-state-${state}`,
                        disabled: busyKey === key,
                        onClick: () => void handleAnswer(question, state),
                      }))}
                    />
                  </div>
                ) : null}
              </article>
            );
          })}
        </CardBody>
      </Card>

      <Card>
        <CardHeader title="Kiểm soát đã xác nhận" />
        <CardBody className="p-0">
          <DataTable
            columns={passedColumns}
            rows={passedControls}
            rowKey={(row) => `${row.rule_id}-${row.target_key}-${row.verification_field}`}
            empty="Chưa có kiểm soát nào được xác nhận"
          />
        </CardBody>
      </Card>
    </div>
  );
});
