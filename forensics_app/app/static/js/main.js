/**
 * main.js — ForensicChain Digital Forensics Platform
 * Global JavaScript: sidebar toggle, live clock, utilities.
 */

/* ============================================================
   SIDEBAR TOGGLE
   ============================================================ */
(function () {
  const sidebar   = document.getElementById('sidebar');
  const toggleBtn = document.getElementById('sidebarToggle');
  const COLLAPSED_KEY = 'fc_sidebar_collapsed';

  if (!sidebar || !toggleBtn) return;

  // Restore saved sidebar state
  if (localStorage.getItem(COLLAPSED_KEY) === 'true') {
    sidebar.classList.add('collapsed');
  }

  toggleBtn.addEventListener('click', function () {
    sidebar.classList.toggle('collapsed');
    localStorage.setItem(COLLAPSED_KEY, sidebar.classList.contains('collapsed'));
  });
})();


/* ============================================================
   LIVE CLOCK (Topbar)
   ============================================================ */
(function () {
  const clockEl = document.getElementById('topbarClock');
  if (!clockEl) return;

  function updateClock() {
    const now = new Date();
    // Format: 2024-11-14  16:22:05 UTC
    const date = now.toISOString().replace('T', '  ').substring(0, 19) + ' UTC';
    clockEl.textContent = date;
  }
  updateClock();
  setInterval(updateClock, 1000);
})();


/* ============================================================
   BOOTSTRAP TOOLTIP INIT
   ============================================================ */
document.addEventListener('DOMContentLoaded', function () {
  const tooltipEls = document.querySelectorAll('[data-bs-toggle="tooltip"], [title]');
  tooltipEls.forEach(function (el) {
    // Only init tooltips on elements that Bootstrap handles
    if (el.dataset.bsToggle === 'tooltip') {
      new bootstrap.Tooltip(el);
    }
  });
});


/* ============================================================
   AUTO-DISMISS ALERTS AFTER 8 SECONDS
   ============================================================ */
document.addEventListener('DOMContentLoaded', function () {
  const alerts = document.querySelectorAll('.alert.alert-success, .alert.alert-info');
  alerts.forEach(function (alert) {
    setTimeout(function () {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
      if (bsAlert) bsAlert.close();
    }, 8000);
  });
});


/* ============================================================
   GLOBAL UTILITY — Format bytes (exposed for templates)
   ============================================================ */
window.fcFormatBytes = function (bytes) {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) {
    bytes /= 1024;
    i++;
  }
  return bytes.toFixed(1) + ' ' + units[i];
};
