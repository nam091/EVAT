/**
 * SAC Threat Modeling & VA Platform - air-gapped Draw.io pre-configuration.
 * Mounted read-only over /usr/local/tomcat/webapps/draw/js/PreConfig.js.
 * Cloud storage integrations (Google Drive, OneDrive, GitHub, GitLab, Dropbox,
 * Trello, Notion) are disabled here, by offline=1 URL params, by CSP
 * connect-src 'self', and by the Docker internal network (no egress).
 *
 * The SAC Architecture & DFD library (24 entries) is served same-origin from
 * /drawio/sac-threat-modeling.xml (mounted read-only into the drawio webapp) and
 * seeded into localStorage so the offline Draw.io sidebar loads it on startup
 * without any external URL. Built-in Kubernetes, Network 2018 and Cisco19
 * libraries are bundled in the image and opened by default.
 */
window.DRAWIO_PUBLIC_BUILD = true;
window.EXPORT_URL = null;
window.DRAWIO_BASE_URL = null;
window.DRAWIO_VIEWER_URL = null;
window.DRAWIO_LIGHTBOX_URL = null;
window.DRAW_MATH_URL = 'math4/es5';

var SAC_LIBRARIES = [
  { title: 'SAC Architecture & DFD', url: '/drawio/sac-threat-modeling.xml' }
];
try {
  for (var sacIndex = 0; sacIndex < SAC_LIBRARIES.length; sacIndex++) {
    var sacLibrary = SAC_LIBRARIES[sacIndex];
    var sacLibRequest = new XMLHttpRequest();
    sacLibRequest.open('GET', sacLibrary.url, false);
    sacLibRequest.send(null);
    if (sacLibRequest.status === 200 && sacLibRequest.responseText.indexOf('<mxlibrary>') === 0) {
      window.localStorage.setItem(sacLibrary.title, sacLibRequest.responseText);
    }
  }
} catch (sacLibError) {
  // The editor still works with the default shapes if the local libraries cannot be seeded.
}

window.DRAWIO_CONFIG = {
  enableWebFonts: false,
  enableAi: false,
  enableChatGpt: false,
  enableAiClipboard: false,
  enableRealtime: false,
  enableServiceWorker: false,
  enableCustomLibraries: false,
  enableCustomGitLabUrl: false,
  enableExportUrl: false,
  enableModernLightbox: false,
  defaultTheme: 'kennedy',
  defaultMode: 'light',
  defaultLibraries: 'kubernetes;network;cisco19',
  defaultCustomLibraries: ['L' + encodeURIComponent('SAC Architecture & DFD')]
};
urlParams['sync'] = 'manual';
urlParams['offline'] = '1';
