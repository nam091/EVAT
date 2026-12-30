import ELK from "elkjs/lib/elk.bundled.js";

interface ElkChild {
  id: string;
  width: number;
  height: number;
}

interface ElkEdge {
  id: string;
  sources: string[];
  targets: string[];
}

interface ElkGraphPayload {
  id: string;
  layoutOptions: Record<string, string>;
  children: ElkChild[];
  edges: ElkEdge[];
}

interface WorkerRequest {
  type?: "layout" | "cancel";
  requestId?: number;
  graph?: ElkGraphPayload;
}

interface WorkerResponse {
  requestId: number;
  children?: { id: string; x?: number; y?: number }[];
  error?: string;
}

const elk = new ELK();
const cancelled = new Set<number>();
const ctx = self as unknown as {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage: (message: WorkerResponse) => void;
};

ctx.onmessage = async (event: MessageEvent<WorkerRequest>) => {
  const data = event.data;
  if (!data || typeof data.requestId !== "number") return;
  if (data.type === "cancel") {
    cancelled.add(data.requestId);
    return;
  }
  if (!data.graph) return;
  const requestId = data.requestId;
  try {
    const result = await elk.layout(data.graph);
    if (cancelled.has(requestId)) {
      cancelled.delete(requestId);
      return;
    }
    ctx.postMessage({
      requestId,
      children: (result.children ?? []).map((child) => ({ id: child.id, x: child.x ?? 0, y: child.y ?? 0 })),
    });
  } catch (error) {
    cancelled.delete(requestId);
    ctx.postMessage({ requestId, error: error instanceof Error ? error.message : String(error) });
  }
};
