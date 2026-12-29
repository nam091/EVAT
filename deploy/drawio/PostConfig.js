/**
 * SAC Threat Modeling & VA Platform - air-gapped Draw.io post-configuration.
 * Runs after init.js: remove external icon/asset search endpoints.
 */
window.ICONSEARCH_PATH = null;
window.ICON_SERVICE_PATH = null;

// Keep the offline library sidebar visible when the host app sidebar toggles:
// Draw.io auto-hides the shapes panel when the iframe crosses its responsive
// breakpoint (smallScreenWidth - 160), which would hide SAC DFD Standard,
// Networks and Kubernetes after collapsing/expanding the app sidebar. The
// format panel keeps its normal responsive behaviour.
if (window.EditorUi && EditorUi.prototype.windowResized) {
  var sacWindowResized = EditorUi.prototype.windowResized;
  EditorUi.prototype.windowResized = function () {
    var ui = this;
    var shapesWasVisible = ui.isShapesPanelVisible ? ui.isShapesPanelVisible() : false;
    sacWindowResized.apply(ui, arguments);
    if (shapesWasVisible && ui.sidebarEnabled) {
      window.setTimeout(function () {
        if (!ui.isShapesPanelVisible()) ui.toggleShapesPanel(true, true);
      }, 350);
    }
  };
}
