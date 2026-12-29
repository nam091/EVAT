import { useCallback, useEffect, useState } from "react";

import { useIngestJobs, type IngestPhase } from "../contexts/IngestJobContext";
import { apiFetch, errorMessage } from "../lib/api";
import type { AssetFormValues, FlowFormValues } from "../lib/diagram";
import type { AdIngestResult } from "../lib/ad/types";
import type { CloudIngestResult } from "../lib/cloud/types";
import type { NetworkIngestResult } from "../lib/network/types";
import type { Asset, Diagram, Finding, Flow, IngestJob, K8sIngestResult } from "../lib/types";
import { toast } from "../stores/toast";

export function useDiagramRegistry(projectId: string) {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [flows, setFlows] = useState<Flow[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [diagrams, setDiagrams] = useState<Diagram[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);
  const [k8sFiles, setK8sFiles] = useState<{ sanitized: File | null; crb: File | null; roles: File | null }>({
    sanitized: null,
    crb: null,
    roles: null,
  });
  const [vaFiles, setVaFiles] = useState<File[]>([]);
  const [k8sSummary, setK8sSummary] = useState<K8sIngestResult | null>(null);
  const [adFiles, setAdFiles] = useState<File[]>([]);
  const [adSummary, setAdSummary] = useState<AdIngestResult | null>(null);
  const [adIngestVersion, setAdIngestVersion] = useState(0);
  const [cloudFiles, setCloudFiles] = useState<File[]>([]);
  const [cloudSummary, setCloudSummary] = useState<CloudIngestResult | null>(null);
  const [cloudIngestVersion, setCloudIngestVersion] = useState(0);
  const [networkFiles, setNetworkFiles] = useState<File[]>([]);
  const [networkSummary, setNetworkSummary] = useState<NetworkIngestResult | null>(null);
  const [networkIngestVersion, setNetworkIngestVersion] = useState(0);
  const {
    job: ingestJob,
    upload: ingestUpload,
    refreshVersion,
    startVaJob,
    cancelJob,
    dismissJob,
  } = useIngestJobs();
  const ingestVersion = refreshVersion[projectId] ?? 0;
  const vaJob: IngestJob | null = ingestJob && ingestJob.project_id === projectId ? ingestJob : null;
  const vaUploadProgress = ingestUpload && ingestUpload.projectId === projectId ? ingestUpload.progress : null;
  const vaPhase: IngestPhase =
    ingestUpload?.projectId === projectId
      ? "uploading"
      : vaJob
        ? vaJob.status === "COMPLETED"
          ? "completed"
          : vaJob.status === "CANCELLED"
            ? "cancelled"
            : vaJob.status === "FAILED"
              ? "failed"
              : "processing"
        : "idle";

  const loadRegistry = useCallback(async () => {
    const [assetList, flowList, findingList] = await Promise.all([
      apiFetch<Asset[]>(`/projects/${projectId}/assets`),
      apiFetch<Flow[]>(`/projects/${projectId}/flows`),
      apiFetch<Finding[]>(`/projects/${projectId}/findings`),
    ]);
    setAssets(assetList);
    setFlows(flowList);
    setFindings(findingList);
  }, [projectId]);

  const loadDiagrams = useCallback(async () => {
    const list = await apiFetch<Diagram[]>(`/projects/${projectId}/diagrams`);
    setDiagrams(list);
    return list;
  }, [projectId]);

  useEffect(() => {
    let cancelled = false;
    setAssets([]);
    setFlows([]);
    setFindings([]);
    setDiagrams([]);
    setK8sSummary(null);
    setVaFiles([]);
    setAdFiles([]);
    setAdSummary(null);
    setAdIngestVersion(0);
    setCloudFiles([]);
    setCloudSummary(null);
    setCloudIngestVersion(0);
    setNetworkFiles([]);
    setNetworkSummary(null);
    setNetworkIngestVersion(0);
    setLoading(true);
    (async () => {
      try {
        await Promise.all([loadRegistry(), loadDiagrams()]);
      } catch (err) {
        if (!cancelled) toast("error", "Không tải được dữ liệu dự án", errorMessage(err));
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [projectId, loadRegistry, loadDiagrams]);

  useEffect(() => {
    if (ingestVersion > 0) void loadRegistry();
  }, [ingestVersion, loadRegistry]);

  const addAsset = async (values: AssetFormValues): Promise<boolean> => {
    let selectors: Record<string, unknown>;
    try {
      selectors = JSON.parse(values.selectors || "{}") as Record<string, unknown>;
    } catch {
      toast("error", "Selectors không phải JSON hợp lệ", 'Ví dụ: {"k8s_workload": "auth-service"}');
      return false;
    }
    selectors.component_type = values.componentType;
    const exposureFlags: Record<string, boolean> = {};
    if (values.componentType === "people_actor") {
      selectors.privilege_tier = values.privilegeTier;
      if (values.actorLabel.trim()) selectors.actor_label = values.actorLabel.trim();
      exposureFlags.has_mfa = values.hasMfa;
      exposureFlags.has_pam_jit = values.hasPamJit;
      exposureFlags.endpoint_edr = values.endpointEdr;
    }
    setBusy("asset");
    try {
      await apiFetch(`/projects/${projectId}/assets`, {
        method: "POST",
        body: JSON.stringify({
          asset_key: values.asset_key.trim(),
          owner_team: values.owner_team.trim(),
          zone: values.zone.trim(),
          selectors,
          exposure_flags: exposureFlags,
        }),
      });
      toast("success", "Đã thêm asset", values.asset_key);
      await loadRegistry();
      return true;
    } catch (err) {
      toast("error", "Không thêm được asset", errorMessage(err));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const addFlow = async (values: FlowFormValues): Promise<boolean> => {
    setBusy("flow");
    try {
      await apiFetch(`/projects/${projectId}/flows`, {
        method: "POST",
        body: JSON.stringify({
          flow_key: values.flow_key.trim(),
          auth_mode: values.auth_mode,
          op_type: values.op_type,
          data_class: values.data_class,
          crosses_trust_boundary: values.crosses_trust_boundary,
          has_object_id_param: values.has_object_id_param,
        }),
      });
      toast("success", "Đã thêm flow", values.flow_key);
      await loadRegistry();
      return true;
    } catch (err) {
      toast("error", "Không thêm được flow", errorMessage(err));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const readJsonFile = async (file: File): Promise<unknown> => JSON.parse(await file.text());

  const ingestK8s = async () => {
    if (!k8sFiles.sanitized) {
      toast("error", "Thiếu file sanitized", "Chọn file k8s_*_sanitized.json.");
      return;
    }
    setBusy("k8s");
    try {
      const payload: Record<string, unknown> = { sanitized: await readJsonFile(k8sFiles.sanitized) };
      if (k8sFiles.crb) payload.clusterrolebindings = await readJsonFile(k8sFiles.crb);
      if (k8sFiles.roles) payload.rbac_roles = await readJsonFile(k8sFiles.roles);
      const result = await apiFetch<K8sIngestResult>(`/projects/${projectId}/ingest/k8s`, {
        method: "POST",
        body: JSON.stringify(payload),
      });
      setK8sSummary(result);
      toast(
        "success",
        "Ingest K8s hoàn tất",
        `${result.workloads} workload, ${result.findings.created} finding mới, ${result.findings.updated} cập nhật`,
      );
      await loadRegistry();
    } catch (err) {
      toast("error", "Ingest K8s thất bại", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const ingestVa = async () => {
    if (vaFiles.length === 0) {
      toast("error", "Thiếu file VA", "Chọn ít nhất một file VA findings (.csv hoặc .nessus).");
      return;
    }
    await startVaJob(projectId, vaFiles);
  };

  const ingestAd = async (): Promise<AdIngestResult | null> => {
    if (adFiles.length === 0) {
      toast("error", "Thiếu file BloodHound", "Chọn ít nhất một file JSON hoặc ZIP BloodHound.");
      return null;
    }
    setBusy("ad");
    try {
      const form = new FormData();
      for (const file of adFiles) form.append("files", file, file.name);
      const result = await apiFetch<AdIngestResult>(`/projects/${projectId}/ingest/ad`, {
        method: "POST",
        body: form,
      });
      setAdSummary(result);
      setAdFiles([]);
      setAdIngestVersion((value) => value + 1);
      toast(
        "success",
        "Ingest AD hoàn tất",
        `${result.principals.total} principal, ${result.relations.total} quan hệ, ${result.tier0} Tier-0`,
      );
      return result;
    } catch (err) {
      toast("error", "Ingest AD thất bại", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  };

  const ingestCloud = async (): Promise<CloudIngestResult | null> => {
    if (cloudFiles.length === 0) {
      toast("error", "Thiếu file Terraform", "Chọn ít nhất một file Terraform JSON hoặc ZIP.");
      return null;
    }
    setBusy("cloud");
    try {
      const form = new FormData();
      for (const file of cloudFiles) form.append("files", file, file.name);
      const result = await apiFetch<CloudIngestResult>(`/projects/${projectId}/ingest/cloud`, {
        method: "POST",
        body: form,
      });
      setCloudSummary(result);
      setCloudFiles([]);
      setCloudIngestVersion((value) => value + 1);
      toast(
        "success",
        "Ingest Cloud hoàn tất",
        `${result.resources.total} tài nguyên, ${result.relations.total} quan hệ, ${result.crown_jewels} crown jewels`,
      );
      return result;
    } catch (err) {
      toast("error", "Ingest Cloud thất bại", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  };


  const ingestNetwork = async (): Promise<NetworkIngestResult | null> => {
    if (networkFiles.length === 0) {
      toast("error", "Thiếu file cấu hình mạng", "Chọn ít nhất một file Cisco, FortiGate, YAML/JSON, CSV hoặc ZIP.");
      return null;
    }
    setBusy("network");
    try {
      const form = new FormData();
      for (const file of networkFiles) form.append("files", file, file.name);
      const result = await apiFetch<NetworkIngestResult>(`/projects/${projectId}/ingest/network`, {
        method: "POST",
        body: form,
      });
      setNetworkSummary(result);
      setNetworkFiles([]);
      setNetworkIngestVersion((value) => value + 1);
      toast(
        "success",
        "Ingest Network hoàn tất",
        `${result.nodes.total} node, ${result.links.total} link, ${result.crown_jewels} crown jewels`,
      );
      return result;
    } catch (err) {
      toast("error", "Ingest Network thất bại", errorMessage(err));
      return null;
    } finally {
      setBusy(null);
    }
  };

  const cancelVaJob = async () => {
    await cancelJob();
  };

  const dismissVaJob = () => {
    dismissJob();
  };

  return {
    assets,
    flows,
    findings,
    diagrams,
    loading,
    busy,
    k8sFiles,
    setK8sFiles,
    vaFiles,
    setVaFiles,
    vaJob,
    vaUploadProgress,
    vaPhase,
    k8sSummary,
    adFiles,
    setAdFiles,
    adSummary,
    adIngestVersion,
    cloudFiles,
    setCloudFiles,
    cloudSummary,
    cloudIngestVersion,
    networkFiles,
    setNetworkFiles,
    networkSummary,
    networkIngestVersion,
    loadRegistry,
    loadDiagrams,
    addAsset,
    addFlow,
    ingestK8s,
    ingestVa,
    ingestAd,
    ingestCloud,
    ingestNetwork,
    cancelVaJob,
    dismissVaJob,
  };
}
