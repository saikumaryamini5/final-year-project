/**
 * main.js — ForensicChain Digital Forensics Platform
 * Interactive UI Engine: sidebar collapse, live clock, search filters, OTP handling, drag-and-drop.
 */

document.addEventListener("DOMContentLoaded", function () {
  /* ============================================================
     1. SIDEBAR TOGGLE & PERSISTENCE
     ============================================================ */
  const sidebar = document.getElementById("sidebar");
  const toggleBtn = document.getElementById("sidebarToggle");
  const COLLAPSED_KEY = "fc_sidebar_collapsed";

  if (sidebar && toggleBtn) {
    if (localStorage.getItem(COLLAPSED_KEY) === "true") {
      sidebar.classList.add("collapsed");
    }

    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("collapsed");
      localStorage.setItem(COLLAPSED_KEY, sidebar.classList.contains("collapsed"));
    });
  }

  /* ============================================================
     2. LIVE UTC CLOCK (Header)
     ============================================================ */
  const clockEl = document.getElementById("topbarClock");
  if (clockEl) {
    function updateClock() {
      const now = new Date();
      clockEl.textContent = now.toISOString().replace("T", "  ").substring(0, 19) + " UTC";
    }
    updateClock();
    setInterval(updateClock, 1000);
  }

  /* ============================================================
     3. BOOTSTRAP TOOLTIPS
     ============================================================ */
  const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"], [title]'));
  tooltipTriggerList.forEach(function (el) {
    if (el.dataset.bsToggle === "tooltip") {
      new bootstrap.Tooltip(el);
    }
  });

  /* ============================================================
     4. AUTO-DISMISS ALERTS
     ============================================================ */
  const alerts = document.querySelectorAll(".alert.alert-success, .alert.alert-info");
  alerts.forEach(function (alert) {
    setTimeout(function () {
      const bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
      if (bsAlert) bsAlert.close();
    }, 7000);
  });

  /* ============================================================
     5. DRAG & DROP FILE UPLOAD AREA
     ============================================================ */
  const dropzone = document.getElementById("uploadDropzone");
  const fileInput = document.getElementById("evidence_file");
  const fileSelectedDisplay = document.getElementById("fileSelectedDisplay");

  if (dropzone && fileInput) {
    ["dragenter", "dragover"].forEach(eventName => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add("dragover");
      }, false);
    });

    ["dragleave", "drop"].forEach(eventName => {
      dropzone.addEventListener(eventName, (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove("dragover");
      }, false);
    });

    dropzone.addEventListener("drop", (e) => {
      const dt = e.dataTransfer;
      const files = dt.files;
      if (files && files.length > 0) {
        fileInput.files = files;
        updateFileName(files[0]);
      }
    });

    dropzone.addEventListener("click", () => {
      fileInput.click();
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        updateFileName(fileInput.files[0]);
      }
    });

    function updateFileName(file) {
      if (fileSelectedDisplay) {
        fileSelectedDisplay.innerHTML = `
          <div class="alert alert-success d-flex align-items-center justify-content-between p-2 mt-3 mb-0">
            <span><i class="bi bi-file-earmark-check-fill me-2"></i><strong>${file.name}</strong> (${window.fcFormatBytes(file.size)})</span>
            <span class="badge bg-success">Ready to Ingest</span>
          </div>`;
      }
    }
  }

  /* ============================================================
     6. OTP 6-BOX AUTO-ADVANCE & VALUE SYNC
     ============================================================ */
  const otpBoxes = document.querySelectorAll(".fc-otp-box");
  const hiddenOtpInput = document.getElementById("hiddenOtpInput");

  if (otpBoxes.length > 0 && hiddenOtpInput) {
    otpBoxes.forEach((box, index) => {
      box.addEventListener("input", (e) => {
        const val = e.target.value.replace(/[^0-9]/g, "");
        e.target.value = val;

        if (val && index < otpBoxes.length - 1) {
          otpBoxes[index + 1].focus();
        }
        syncOtp();
      });

      box.addEventListener("keydown", (e) => {
        if (e.key === "Backspace" && !e.target.value && index > 0) {
          otpBoxes[index - 1].focus();
        }
      });

      box.addEventListener("paste", (e) => {
        e.preventDefault();
        const pasted = (e.clipboardData || window.clipboardData).getData("text").replace(/[^0-9]/g, "");
        if (pasted) {
          for (let i = 0; i < otpBoxes.length; i++) {
            otpBoxes[i].value = pasted[i] || "";
          }
          syncOtp();
          if (pasted.length >= otpBoxes.length) {
            otpBoxes[otpBoxes.length - 1].focus();
          } else {
            otpBoxes[pasted.length].focus();
          }
        }
      });
    });

    function syncOtp() {
      let code = "";
      otpBoxes.forEach(b => code += b.value);
      hiddenOtpInput.value = code;
    }
  }

  /* ============================================================
     7. COPY-TO-CLIPBOARD HELPER
     ============================================================ */
  window.fcCopyText = function (text, btn) {
    navigator.clipboard.writeText(text).then(() => {
      if (btn) {
        const originalHtml = btn.innerHTML;
        btn.innerHTML = '<i class="bi bi-check2 me-1"></i>Copied!';
        btn.classList.add("btn-success");
        btn.classList.remove("btn-outline-secondary");
        setTimeout(() => {
          btn.innerHTML = originalHtml;
          btn.classList.remove("btn-success");
          btn.classList.add("btn-outline-secondary");
        }, 2000);
      }
    });
  };

  /* ============================================================
     8. CLIENT-SIDE SEARCH & FILTERING (Case List, Evidence)
     ============================================================ */
  const searchInput = document.getElementById("fcSearchInput");
  const filterableItems = document.querySelectorAll(".fc-filterable-item");

  if (searchInput && filterableItems.length > 0) {
    searchInput.addEventListener("input", function (e) {
      const q = e.target.value.toLowerCase().trim();
      filterableItems.forEach(item => {
        const text = item.textContent.toLowerCase();
        if (text.includes(q)) {
          item.style.display = "";
        } else {
          item.style.display = "none";
        }
      });
    });
  }
});

/* ============================================================
   GLOBAL UTILITY — Format Bytes
   ============================================================ */
window.fcFormatBytes = function (bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (bytes >= 1024 && i < units.length - 1) {
    bytes /= 1024;
    i++;
  }
  return bytes.toFixed(1) + " " + units[i];
};
