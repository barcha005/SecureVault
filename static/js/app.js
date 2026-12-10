(() => {
  "use strict";

  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const page = document.body.dataset.page || "";
  let documentCache = [];

  class SessionExpired extends Error {}

  function expireSession() {
    window.location.replace("/login?expired=1");
  }

  function toast(message, kind = "info") {
    const region = document.getElementById("toast-region");
    if (!region) return;
    const item = document.createElement("div");
    item.className = `toast ${kind}`;
    item.setAttribute("role", "status");
    item.textContent = message;
    region.append(item);
    window.setTimeout(() => item.remove(), 5200);
  }

  async function readJson(response) {
    try { return await response.json(); }
    catch { return {}; }
  }

  async function apiRequest(url, options = {}, redirectOnUnauthorized = true) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    headers.set("Accept", "application/json");
    if (!["GET", "HEAD", "OPTIONS"].includes(method)) headers.set("X-CSRFToken", csrfToken);
    const response = await fetch(url, { ...options, method, headers, credentials: "same-origin" });
    if (response.status === 401 && redirectOnUnauthorized) {
      expireSession();
      throw new SessionExpired();
    }
    const payload = await readJson(response);
    if (!response.ok) throw new Error(payload.error || "The request could not be completed.");
    return payload;
  }

  function formatBytes(value) {
    const bytes = Number(value);
    if (!Number.isFinite(bytes) || bytes < 0) return "—";
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const amount = bytes / (1024 ** exponent);
    return `${amount.toLocaleString(undefined, { maximumFractionDigits: exponent ? 1 : 0 })} ${units[exponent]}`;
  }

  function formatDate(value, style = "short") {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(undefined, style === "long"
      ? { dateStyle: "medium", timeStyle: "short" }
      : { dateStyle: "medium" }).format(date);
  }

  function categoryLabel(value) {
    return ({ documents: "Documents", images: "Images", videos: "Videos", spreadsheets: "Spreadsheets", archives: "Archives" })[value] || "Other";
  }

  function fileGlyph(extension) {
    const ext = String(extension || "FILE").replace(/^\./, "").slice(0, 4).toUpperCase();
    const type = ({ jpg: "image", jpeg: "image", png: "image", webp: "image", gif: "image", bmp: "image", tiff: "image",
      mp4: "video", mov: "video", avi: "video", mkv: "video", webm: "video",
      xls: "spreadsheet", xlsx: "spreadsheet", csv: "spreadsheet", ods: "spreadsheet",
      zip: "archive", "7z": "archive" })[String(extension || "").toLowerCase()] || "document";
    return { ext, type };
  }

  async function loadAllDocuments() {
    const first = await apiRequest("/api/documents?limit=100&offset=0");
    const records = [...(first.documents || [])];
    for (let offset = records.length; offset < first.total; offset += 100) {
      const next = await apiRequest(`/api/documents?limit=100&offset=${offset}`);
      records.push(...(next.documents || []));
    }
    return { total: first.total || 0, documents: records };
  }

  function makeFileCell(doc) {
    const { ext, type } = fileGlyph(doc.file_extension);
    const cell = document.createElement("div");
    cell.className = "document-name-cell";
    const icon = document.createElement("span");
    icon.className = `file-icon ${type}`;
    icon.textContent = ext;
    const copy = document.createElement("span");
    const name = document.createElement("a");
    name.href = `/documents/${encodeURIComponent(doc.id)}`;
    name.textContent = doc.original_filename || "Unnamed file";
    name.title = doc.original_filename || "Unnamed file";
    const sub = document.createElement("small");
    sub.textContent = `${String(doc.file_extension || "").toUpperCase()} · ${doc.mime_type || "Unknown type"}`;
    copy.append(name, sub);
    cell.append(icon, copy);
    return cell;
  }

  function makeActionCell(doc) {
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const details = document.createElement("a");
    details.className = "icon-action";
    details.href = `/documents/${encodeURIComponent(doc.id)}`;
    details.textContent = "Details";
    const download = document.createElement("button");
    download.type = "button";
    download.className = "icon-action";
    download.dataset.downloadDocument = doc.id;
    download.textContent = "Download";
    actions.append(details, download);
    return actions;
  }

  function renderDocumentTable(records) {
    const body = document.getElementById("documents-body");
    const empty = document.getElementById("documents-empty");
    const count = document.getElementById("document-count");
    if (!body || !empty || !count) return;
    body.replaceChildren();
    empty.hidden = records.length !== 0;
    count.textContent = `${records.length} ${records.length === 1 ? "document" : "documents"}`;
    for (const doc of records) {
      const row = document.createElement("tr");
      const name = document.createElement("td"); name.append(makeFileCell(doc));
      const category = document.createElement("td");
      const pill = document.createElement("span"); pill.className = "category-pill"; pill.textContent = categoryLabel(doc.file_category); category.append(pill);
      const size = document.createElement("td"); size.textContent = formatBytes(doc.file_size);
      const date = document.createElement("td"); date.textContent = formatDate(doc.created_at);
      const status = document.createElement("td");
      const statusPill = document.createElement("span"); statusPill.className = "status-pill";
      const statusDot = document.createElement("i"); statusPill.append(statusDot, document.createTextNode("Encrypted")); status.append(statusPill);
      const actions = document.createElement("td"); actions.append(makeActionCell(doc));
      row.append(name, category, size, date, status, actions);
      body.append(row);
    }
  }

  function applyDocumentFilters() {
    const search = (document.getElementById("document-search")?.value || "").trim().toLocaleLowerCase();
    const category = document.getElementById("category-filter")?.value || "";
    const sort = document.getElementById("document-sort")?.value || "newest";
    const filtered = documentCache.filter(doc => {
      const searchable = `${doc.original_filename} ${doc.file_extension} ${doc.mime_type} ${categoryLabel(doc.file_category)}`.toLocaleLowerCase();
      return (!search || searchable.includes(search)) && (!category || doc.file_category === category);
    });
    filtered.sort((a, b) => {
      if (sort === "oldest") return new Date(a.created_at) - new Date(b.created_at);
      if (sort === "name") return String(a.original_filename).localeCompare(String(b.original_filename));
      if (sort === "size") return Number(b.file_size) - Number(a.file_size);
      return new Date(b.created_at) - new Date(a.created_at);
    });
    renderDocumentTable(filtered);
  }

  function renderRecent(records) {
    const target = document.getElementById("dashboard-recent");
    if (!target) return;
    target.replaceChildren();
    if (!records.length) {
      const empty = document.createElement("div"); empty.className = "empty-inline"; empty.textContent = "Your vault is ready for its first file.";
      target.append(empty); return;
    }
    for (const doc of records.slice(0, 6)) {
      const row = document.createElement("div"); row.className = "data-row";
      row.append(makeFileCell(doc));
      const time = document.createElement("time"); time.textContent = formatDate(doc.created_at);
      row.append(time); target.append(row);
    }
  }

  function renderCategories(records) {
    const target = document.getElementById("dashboard-categories");
    if (!target) return;
    target.replaceChildren();
    const categories = ["documents", "images", "videos", "spreadsheets", "archives"];
    const counts = Object.fromEntries(categories.map(category => [category, 0]));
    records.forEach(doc => { if (Object.hasOwn(counts, doc.file_category)) counts[doc.file_category] += 1; });
    const largest = Math.max(1, ...Object.values(counts));
    for (const category of categories) {
      const row = document.createElement("div"); row.className = "category-row";
      const label = document.createElement("span"); label.className = "category-row-label";
      const dot = document.createElement("i");
      if (category === "images") dot.style.background = "#69dfbb";
      if (category === "videos") dot.style.background = "#b491ff";
      if (category === "spreadsheets") dot.style.background = "#69df93";
      if (category === "archives") dot.style.background = "#ffc676";
      label.append(dot, document.createTextNode(categoryLabel(category)));
      const count = document.createElement("strong"); count.textContent = String(counts[category]);
      const meter = document.createElement("div"); meter.className = "category-meter";
      const fill = document.createElement("span"); fill.style.width = `${counts[category] ? Math.max(5, counts[category] / largest * 100) : 0}%`;
      meter.append(fill); row.append(label, count, meter); target.append(row);
    }
  }

  async function loadDashboardData() {
    try {
      const [files, account] = await Promise.all([loadAllDocuments(), apiRequest("/account")]);
      documentCache = files.documents;
      const storage = documentCache.reduce((sum, doc) => sum + Number(doc.file_size || 0), 0);
      const documentsStat = document.getElementById("stat-documents");
      if (documentsStat) documentsStat.textContent = files.total.toLocaleString();
      const storageStat = document.getElementById("stat-storage");
      if (storageStat) storageStat.textContent = formatBytes(storage);
      const categoryStat = document.getElementById("stat-categories");
      if (categoryStat) categoryStat.textContent = String(new Set(documentCache.map(doc => doc.file_category)).size);
      const sidebarName = document.getElementById("sidebar-username");
      if (sidebarName) sidebarName.textContent = account.full_name || account.username;
      const greeting = document.getElementById("dashboard-greeting");
      if (greeting) {
        const firstName = String(account.full_name || account.username || "").trim().split(/\s+/)[0];
        greeting.textContent = firstName ? `Welcome back, ${firstName}` : "Welcome back";
      }
      const initial = (account.full_name || account.username || "S").trim().charAt(0).toUpperCase();
      const avatar = document.getElementById("sidebar-avatar"); if (avatar) avatar.textContent = initial;
      const topAvatar = document.querySelector(".topbar-avatar"); if (topAvatar) topAvatar.textContent = initial;
      renderRecent(documentCache);
      renderCategories(documentCache);
    } catch (error) {
      if (!(error instanceof SessionExpired)) toast(error.message || "Could not load your vault.", "error");
    }
  }

  async function loadDocumentsPage() {
    const body = document.getElementById("documents-body");
    if (!body) return;
    try {
      const result = await loadAllDocuments();
      documentCache = result.documents;
      applyDocumentFilters();
    } catch (error) {
      if (!(error instanceof SessionExpired)) {
        body.replaceChildren();
        const row = document.createElement("tr"); const cell = document.createElement("td"); cell.colSpan = 6; cell.className = "empty-inline"; cell.textContent = error.message || "Could not load documents."; row.append(cell); body.append(row);
      }
    }
  }

  async function loadDocumentDetails() {
    const root = document.getElementById("document-detail");
    if (!root) return;
    try {
      const result = await apiRequest(`/api/documents/${encodeURIComponent(root.dataset.documentId)}`);
      const doc = result.document;
      const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = value; };
      set("detail-name", doc.original_filename);
      set("detail-size", formatBytes(doc.file_size));
      set("detail-format", String(doc.file_extension || "").toUpperCase());
      set("detail-category", categoryLabel(doc.file_category));
      set("detail-date", formatDate(doc.created_at, "long"));
      set("detail-encryption", `${doc.encryption_algorithm} · v${doc.encryption_version}`);
      set("detail-chunks", Number(doc.chunk_count).toLocaleString());
      const icon = document.getElementById("detail-file-icon");
      if (icon) { const file = fileGlyph(doc.file_extension); icon.className = `file-icon-large ${file.type}`; icon.textContent = file.ext; }
      const button = document.querySelector("[data-download-document]");
      if (button) { button.dataset.filename = doc.original_filename; button.dataset.mimeType = doc.mime_type; }
      document.title = `${doc.original_filename} · SecureVault`;
    } catch (error) {
      if (!(error instanceof SessionExpired)) toast(error.message || "Document not found.", "error");
    }
  }

  async function prepareNativeDownload(button) {
    const id = button.dataset.downloadDocument;
    if (!id) return;
    button.disabled = true;
    try {
      // Check authentication and ownership first; the browser then streams the response natively.
      const result = await apiRequest(`/api/documents/${encodeURIComponent(id)}`);
      const doc = result.document;
      const link = document.createElement("a");
      link.href = `/api/documents/${encodeURIComponent(id)}/download`;
      link.download = doc.original_filename;
      link.hidden = true;
      document.body.append(link);
      link.click();
      link.remove();
      toast("Download started. Integrity is checked before the file is sent.", "success");
    } catch (error) {
      if (!(error instanceof SessionExpired)) toast(error.message || "Download could not be started.", "error");
    } finally {
      button.disabled = false;
    }
  }

  function bindDownloads() {
    document.addEventListener("click", event => {
      const button = event.target.closest("[data-download-document]");
      if (button) prepareNativeDownload(button);
    });
  }

  function bindAuthForms() {
    document.querySelectorAll("[data-auth-form]").forEach(form => {
      form.addEventListener("submit", async event => {
        event.preventDefault();
        const alert = document.getElementById("auth-alert");
        const button = form.querySelector('button[type="submit"]');
        const buttonLabel = button?.querySelector("span:first-child");
        const originalLabel = buttonLabel?.textContent || "Continue";
        if (alert) { alert.hidden = true; alert.textContent = ""; }
        if (button) { button.disabled = true; button.setAttribute("aria-busy", "true"); }
        if (buttonLabel) buttonLabel.textContent = form.dataset.authForm === "login" ? "Signing in…" : "Creating account…";
        const formData = new FormData(form);
        const values = Object.fromEntries(formData.entries());
        delete values.csrf_token;
        try {
          const response = await fetch(form.action, {
            method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json", "Accept": "application/json", "X-CSRFToken": csrfToken },
            body: JSON.stringify(values),
          });
          const payload = await readJson(response);
          if (!response.ok) throw new Error(payload.error || (response.status === 429 ? "Too many attempts. Please try again in a minute." : "Could not complete this request."));
          if (form.dataset.authForm === "login") window.location.assign("/dashboard");
          else window.location.assign("/login?registered=1");
        } catch (error) {
          if (alert) { alert.textContent = error.message || "A network error occurred. Try again."; alert.hidden = false; }
          else toast(error.message || "A network error occurred.", "error");
        } finally {
          if (button) { button.disabled = false; button.removeAttribute("aria-busy"); }
          if (buttonLabel) buttonLabel.textContent = originalLabel;
        }
      });
    });
  }

  function bindPasswordToggles() {
    document.querySelectorAll("[data-password-toggle]").forEach(button => {
      button.addEventListener("click", () => {
        const input = document.getElementById(button.dataset.passwordToggle);
        if (!input) return;
        const show = input.type === "password";
        input.type = show ? "text" : "password";
        button.textContent = show ? "Hide" : "Show";
        button.setAttribute("aria-label", `${show ? "Hide" : "Show"} ${input.id === "confirm_password" ? "confirmation " : ""}password`);
        button.setAttribute("aria-pressed", String(show));
      });
    });
  }

  function bindLogout() {
    document.querySelectorAll("[data-logout-form]").forEach(form => form.addEventListener("submit", async event => {
      event.preventDefault();
      const button = form.querySelector("button"); if (button) button.disabled = true;
      try {
        await apiRequest(form.action, { method: "POST", body: new FormData(form) });
        window.location.assign("/");
      } catch (error) {
        if (!(error instanceof SessionExpired)) toast(error.message || "Could not sign out.", "error");
        if (button) button.disabled = false;
      }
    }));
  }

  const extensions = new Set(["pdf","doc","docx","txt","rtf","jpg","jpeg","png","webp","gif","bmp","tiff","mp4","mov","avi","mkv","webm","xls","xlsx","csv","ods","zip","7z"]);
  function bindUpload() {
    const root = document.getElementById("upload-app");
    const form = document.getElementById("upload-form");
    const input = document.getElementById("file-input");
    const zone = document.getElementById("drop-zone");
    if (!root || !form || !input || !zone) return;
    const maxSize = Number(root.dataset.maxFileSize || 0);
    const filesPanel = document.getElementById("selected-files");
    const startButton = document.getElementById("start-upload");
    const progressPanel = document.getElementById("upload-progress");
    const maxLabel = document.getElementById("max-size-label");
    if (maxLabel) maxLabel.textContent = formatBytes(maxSize);
    let selectedFiles = [];

    const setFiles = files => {
      selectedFiles = Array.from(files || []);
      filesPanel.replaceChildren();
      for (const [index, file] of selectedFiles.entries()) {
        const row = document.createElement("div"); row.className = "selected-file";
        const icon = document.createElement("span"); const ext = file.name.split(".").pop().toLowerCase();
        icon.className = `file-icon ${fileGlyph(ext).type}`; icon.textContent = fileGlyph(ext).ext;
        const copy = document.createElement("span"); const name = document.createElement("b"); name.textContent = file.name;
        const size = document.createElement("small"); size.textContent = formatBytes(file.size); copy.append(name, size);
        const remove = document.createElement("button"); remove.className = "remove-file"; remove.type = "button"; remove.textContent = "×"; remove.setAttribute("aria-label", `Remove ${file.name}`);
        remove.addEventListener("click", () => setFiles(selectedFiles.filter((_, i) => i !== index)));
        row.append(icon, copy, remove); filesPanel.append(row);
      }
      filesPanel.hidden = selectedFiles.length === 0;
      startButton.disabled = selectedFiles.length === 0;
    };

    document.getElementById("browse-files")?.addEventListener("click", () => input.click());
    zone.addEventListener("click", event => { if (event.target.id !== "browse-files") input.click(); });
    zone.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); input.click(); } });
    input.addEventListener("change", () => { setFiles(input.files); input.value = ""; });
    ["dragenter", "dragover"].forEach(name => zone.addEventListener(name, event => { event.preventDefault(); zone.classList.add("drag-over"); }));
    ["dragleave", "drop"].forEach(name => zone.addEventListener(name, event => { event.preventDefault(); zone.classList.remove("drag-over"); }));
    zone.addEventListener("drop", event => setFiles(event.dataTransfer.files));

    function uploadOne(file, index, total, completedBytes, totalBytes) {
      return new Promise((resolve, reject) => {
        const extension = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "";
        if (!extensions.has(extension)) { resolve({ ok: false, message: `${file.name}: unsupported extension.` }); return; }
        if (file.size > maxSize) { resolve({ ok: false, message: `${file.name}: exceeds the ${formatBytes(maxSize)} file limit.` }); return; }
        const request = new XMLHttpRequest();
        const data = new FormData(); data.append("file", file, file.name);
        request.open("POST", "/api/documents");
        request.withCredentials = true;
        request.setRequestHeader("Accept", "application/json");
        request.setRequestHeader("X-CSRFToken", csrfToken);
        const title = document.getElementById("progress-title");
        const filename = document.getElementById("progress-file");
        const percent = document.getElementById("progress-percent");
        const bar = document.getElementById("progress-bar");
        const count = document.getElementById("progress-count");
        filename.textContent = file.name;
        count.textContent = `File ${index + 1} of ${total}`;
        request.upload.onprogress = event => {
          if (!event.lengthComputable) return;
          const transferred = Math.min(file.size, file.size * event.loaded / event.total);
          const overall = totalBytes ? Math.round((completedBytes + transferred) / totalBytes * 100) : 100;
          bar.style.width = `${overall}%`; percent.textContent = `${overall}%`;
          if (title) title.textContent = "Transferring file securely…";
        };
        request.upload.onload = () => { if (title) title.textContent = "Upload received · encrypting and storing…"; };
        request.onload = () => {
          let payload = {};
          try { payload = JSON.parse(request.responseText); } catch { /* use generic response */ }
          if (request.status === 401) { expireSession(); reject(new SessionExpired()); return; }
          if (request.status >= 200 && request.status < 300) {
            bar.style.width = `${Math.round((completedBytes + file.size) / Math.max(1, totalBytes) * 100)}%`;
            percent.textContent = `${Math.round((completedBytes + file.size) / Math.max(1, totalBytes) * 100)}%`;
            if (title) title.textContent = "Encrypted and stored";
            resolve({ ok: true, message: `${file.name} is encrypted and stored.` });
          } else resolve({ ok: false, message: `${file.name}: ${payload.error || "Upload failed."}` });
        };
        request.onerror = () => resolve({ ok: false, message: `${file.name}: network error. Please retry.` });
        request.onabort = () => resolve({ ok: false, message: `${file.name}: upload canceled.` });
        request.onloadend = () => { if (request.status === 413) resolve({ ok: false, message: `${file.name}: request exceeds the server upload limit.` }); };
        request.send(data);
      });
    }

    form.addEventListener("submit", async event => {
      event.preventDefault();
      if (!selectedFiles.length) { toast("Choose at least one file first.", "error"); return; }
      startButton.disabled = true;
      progressPanel.hidden = false;
      document.getElementById("progress-bar").style.width = "0%";
      document.getElementById("progress-percent").textContent = "0%";
      document.getElementById("progress-title").textContent = "Preparing upload…";
      const resultList = document.getElementById("upload-results"); resultList.replaceChildren();
      const allowedByClient = file => {
        const extension = file.name.includes(".") ? file.name.split(".").pop().toLowerCase() : "";
        return extensions.has(extension) && file.size <= maxSize;
      };
      const validBytes = selectedFiles.reduce((sum, file) => sum + (allowedByClient(file) ? file.size : 0), 0);
      let completedBytes = 0; let failures = 0;
      for (const [index, file] of selectedFiles.entries()) {
        try {
          const result = await uploadOne(file, index, selectedFiles.length, completedBytes, validBytes);
          const line = document.createElement("div"); line.className = `upload-result${result.ok ? "" : " error"}`; line.textContent = result.message; resultList.append(line);
          if (!result.ok) failures += 1;
          if (allowedByClient(file)) completedBytes += file.size;
        } catch (error) {
          if (error instanceof SessionExpired) return;
          failures += 1;
        }
      }
      const title = document.getElementById("progress-title");
      title.textContent = failures ? "Upload finished with errors" : "All files are in your vault";
      if (!failures) toast("All selected files were encrypted and stored.", "success");
      else toast(`${failures} file${failures === 1 ? "" : "s"} could not be uploaded.`, "error");
      startButton.disabled = false;
    });
  }

  function bindSearchAndFilters() {
    ["document-search", "category-filter", "document-sort"].forEach(id => {
      document.getElementById(id)?.addEventListener("input", applyDocumentFilters);
      document.getElementById(id)?.addEventListener("change", applyDocumentFilters);
    });
  }

  async function loadProfile() {
    try {
      const account = await apiRequest("/account");
      const initial = (account.full_name || account.username || "S").trim().charAt(0).toUpperCase();
      const set = (id, value) => { const el = document.getElementById(id); if (el) el.textContent = value || "—"; };
      set("profile-name", account.full_name); set("profile-username", `@${account.username}`);
      set("profile-email", account.email); set("profile-handle", account.username);
      set("profile-created", formatDate(account.created_at));
      const avatar = document.getElementById("profile-avatar"); if (avatar) avatar.textContent = initial;
      const sidebarAvatar = document.getElementById("sidebar-avatar"); if (sidebarAvatar) sidebarAvatar.textContent = initial;
      const sidebarName = document.getElementById("sidebar-username"); if (sidebarName) sidebarName.textContent = account.full_name || account.username;
      const topAvatar = document.querySelector(".topbar-avatar"); if (topAvatar) topAvatar.textContent = initial;
    } catch (error) { if (!(error instanceof SessionExpired)) toast(error.message || "Could not load your profile.", "error"); }
  }

  async function loadShellProfile() {
    try {
      const account = await apiRequest("/account");
      const initial = (account.full_name || account.username || "S").trim().charAt(0).toUpperCase();
      const name = document.getElementById("sidebar-username"); if (name) name.textContent = account.full_name || account.username;
      const avatar = document.getElementById("sidebar-avatar"); if (avatar) avatar.textContent = initial;
      const topAvatar = document.querySelector(".topbar-avatar"); if (topAvatar) topAvatar.textContent = initial;
    } catch (error) { if (!(error instanceof SessionExpired)) toast(error.message || "Could not load account navigation.", "error"); }
  }

  function bindMobileNavigation() {
    const sidebar = document.getElementById("sidebar");
    const scrim = document.querySelector(".mobile-scrim");
    const toggle = document.querySelector("[data-menu-toggle]");
    if (!sidebar || !scrim || !toggle) return;
    const close = () => { sidebar.classList.remove("open"); scrim.classList.remove("open"); toggle.setAttribute("aria-expanded", "false"); };
    toggle.addEventListener("click", () => {
      const open = sidebar.classList.toggle("open"); scrim.classList.toggle("open", open); toggle.setAttribute("aria-expanded", String(open));
    });
    scrim.addEventListener("click", close);
    sidebar.querySelectorAll("a").forEach(link => link.addEventListener("click", close));
    document.addEventListener("keydown", event => { if (event.key === "Escape") close(); });
  }

  bindAuthForms();
  bindPasswordToggles();
  bindLogout();
  bindDownloads();
  bindUpload();
  bindSearchAndFilters();
  bindMobileNavigation();
  if (page === "dashboard") loadDashboardData();
  if (page === "documents") loadDocumentsPage();
  if (page === "profile") loadProfile();
  if (document.body.classList.contains("signed-in") && !["dashboard", "profile"].includes(page)) loadShellProfile();
  if (document.getElementById("document-detail")) loadDocumentDetails();
})();
