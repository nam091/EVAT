/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_DRAWIO_URL?: string;
  readonly VITE_DRAWIO_ORIGIN?: string;
  readonly VITE_API_BASE?: string;
  readonly VITE_KEYCLOAK_ISSUER?: string;
  readonly VITE_KEYCLOAK_CLIENT_ID?: string;
  readonly VITE_OIDC_REDIRECT_URI?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
