export interface AssetFormValues {
  asset_key: string;
  owner_team: string;
  zone: string;
  componentType: string;
  selectors: string;
  privilegeTier: string;
  actorLabel: string;
  hasMfa: boolean;
  hasPamJit: boolean;
  endpointEdr: boolean;
}

export const EMPTY_ASSET_FORM: AssetFormValues = {
  asset_key: "",
  owner_team: "",
  zone: "APP",
  componentType: "service_api",
  selectors: "{}",
  privilegeTier: "STANDARD_USER",
  actorLabel: "",
  hasMfa: false,
  hasPamJit: false,
  endpointEdr: false,
};

export interface FlowFormValues {
  flow_key: string;
  auth_mode: string;
  op_type: string;
  data_class: string[];
  crosses_trust_boundary: boolean;
  has_object_id_param: boolean;
}

export const EMPTY_FLOW_FORM: FlowFormValues = {
  flow_key: "",
  auth_mode: "JWT",
  op_type: "WRITE",
  data_class: ["PII"],
  crosses_trust_boundary: true,
  has_object_id_param: false,
};
