(() => {
    "use strict";

    const state = {
        torrents: [],
        session: null,
        sessionStats: null,
        dhtStats: null,
        selected: new Set(),
        activeId: null,
        detailTab: "overview",
        bitfieldGrid: false,
        filter: "all",
        search: "",
        sort: {
            torrents: { col: "id", asc: true },
            files: { col: "name", asc: true },
            peers: { col: "rateToClient", asc: false },
            trackers: { col: "announce", asc: true }
        },
        refreshMs: 5000,
        timer: null,
        authLocked: false,
        authRequired: false,
        pendingDeleteIds: []
    };

    const $ = id => document.getElementById(id);

    const el = {
        rcm: $("rcm"),
        toasts: $("toast-stack"),
        dropOverlay: $("drop-overlay"),
        error: $("error"),
        errorMessage: $("error-message"),
        errorDetails: $("error-details"),
        errorDismiss: $("error-dismiss"),
        torrents: $("torrents"),
        details: $("details"),
        fileDialog: $("file-dialog"),
        searchInput: $("search-input"),
        filterTabs: $("filter-tabs"),
        refreshSelect: $("refresh-select"),
        tunnelBadge: $("tunnel-badge"),
        statDown: $("stat-down"),
        statDownTotal: $("stat-down-total"),
        statUp: $("stat-up"),
        statUpTotal: $("stat-up-total"),
        statDiskPill: $("stat-disk-pill"),
        statDisk: $("stat-disk"),
        statDhtPill: $("stat-dht-pill"),
        statDht: $("stat-dht"),
        btnDhtToggle: $("btn-dht-toggle"),
        btnLogout: $("btn-logout"),
        toolbar: document.querySelector(".toolbar"),
        btnTheme: $("btn-theme"),
        btnStart: $("btn-start"),
        btnPause: $("btn-pause"),
        btnVerify: $("btn-verify"),
        btnReannounce: $("btn-reannounce"),
        btnCopyMagnet: $("btn-copy-magnet"),
        btnDelete: $("btn-delete"),
        loginModal: $("login-modal"),
        loginForm: $("login-form"),
        loginUser: $("login-username"),
        loginPass: $("login-password"),
        loginRemember: $("login-remember"),
        loginError: $("login-error"),
        magnetModal: $("magnet-modal"),
        magnetForm: $("magnet-form"),
        magnetInput: $("magnet-input"),
        deleteModal: $("delete-modal"),
        deleteSummary: $("delete-summary"),
        deleteList: $("delete-list"),
        deleteWithFiles: $("delete-with-files"),
        deleteConfirmBtn: $("delete-confirm-btn"),
        rpcModal: $("rpc-modal"),
        rpcUrlDisplay: $("rpc-url-display"),
        rpcCliExample: $("rpc-cli-example"),
        pwgenUser: $("pwgen-user"),
        pwgenPass: $("pwgen-pass"),
        pwgenOutputWrap: $("pwgen-output-wrap"),
        pwgenOutput: $("pwgen-output"),
        dhtModal: $("dht-modal"),
        dhtHashesContent: $("dht-hashes-content")
    };

    // --- Theme ---
    function initTheme() {
        const saved = localStorage.getItem("i2pd_torrents_theme");
        const prefersLight = window.matchMedia?.("(prefers-color-scheme: light)")?.matches;
        const theme = saved || (prefersLight ? "light" : "dark");
        applyTheme(theme, false);
    }

    function applyTheme(theme, persist = true) {
        document.documentElement.dataset.theme = theme;
        el.btnTheme.textContent = theme === "light" ? "\u263E" : "\u2600";
        el.btnTheme.title = theme === "light" ? "Switch to Dark theme" : "Switch to Light theme";
        if (persist) localStorage.setItem("i2pd_torrents_theme", theme);
        if (state.activeId && state.detailTab === "overview") renderDetails();
    }

    // --- Toasts & Errors ---
    function toast(message, type = "info") {
        const div = document.createElement("div");
        div.className = `toast ${type}`;
        div.textContent = message;
        el.toasts.appendChild(div);
        setTimeout(() => div.remove(), 3200);
    }

    function showError(message = "", details = "") {
        if (!message && !details) {
            el.error.hidden = true;
            return;
        }
        el.error.hidden = false;
        el.errorMessage.textContent = message;
        el.errorDetails.textContent = details || "";
    }

    window.addEventListener("error", ev => showError(`Script error: ${ev.message}`, `${ev.filename}:${ev.lineno}`));
    window.addEventListener("unhandledrejection", ev => {
        if (ev.reason?.status === 401) return;
        showError(`Error: ${ev.reason?.message || ev.reason}`, ev.reason?.details || ev.reason?.stack || "");
    });

    // --- Modals (native <dialog>: top layer, focus trapping, Esc) ---
    function openModal(modalEl) {
        if (!modalEl.isConnected) document.body.appendChild(modalEl);
        if (!modalEl.open) modalEl.showModal();
    }

    function closeModal(modalEl) {
        if (modalEl.open) modalEl.close();
    }

    const closableModals = () => [el.magnetModal, el.deleteModal, el.rpcModal, el.dhtModal];
    const anyModalOpen = () => closableModals().some(m => m.open);

    // the sign-in dialog can't be dismissed while the session is locked
    el.loginModal.addEventListener("cancel", ev => ev.preventDefault());
    el.loginModal.addEventListener("close", () => {
        if (state.authLocked) requestAnimationFrame(() => openModal(el.loginModal));
    });

    document.querySelectorAll("[data-close-modal]").forEach(btn => {
        btn.addEventListener("click", () => {
            const target = $(btn.dataset.closeModal);
            if (target) closeModal(target);
        });
    });

    closableModals().forEach(modal => {
        modal.addEventListener("click", ev => {
            if (ev.target === modal) closeModal(modal);
        });
        // "close" is dispatched asynchronously, the dialog might be open again
        modal.addEventListener("close", () => {
            if (!modal.open) modal.remove();
        });
    });

    // --- Auth flow ---
    function showLogin(errorMsg = "") {
        state.authLocked = true;
        state.authRequired = true;
        stopPolling();
        el.loginError.hidden = !errorMsg;
        el.loginError.textContent = errorMsg;
        openModal(el.loginModal);
        el.loginUser.focus();
    }

    function hideLogin() {
        state.authLocked = false;
        closeModal(el.loginModal);
        el.btnLogout.hidden = !util.auth.signedIn;
    }

    util.rpc.onUnauthorized = () => {
        const hadSession = util.auth.signedIn;
        util.auth.signedIn = false;
        showLogin(hadSession ? "Your session has expired. Please sign in again." : "");
    };

    el.loginForm.addEventListener("submit", async ev => {
        ev.preventDefault();
        const user = el.loginUser.value;
        const pass = el.loginPass.value;
        const remember = el.loginRemember.checked;
        el.loginError.hidden = true;
        const submitBtn = $("login-submit");
        submitBtn.disabled = true;
        try {
            await util.auth.login(user, pass, remember);
            el.loginPass.value = "";
            hideLogin();
            toast("Signed in", "success");
            await refreshAll();
            startPolling();
        } catch (err) {
            el.loginError.hidden = false;
            el.loginError.textContent = err.status === 401
                ? "Invalid username or password."
                : err.status === 429 ? err.message : `Connection failed: ${err.message}`;
        } finally {
            submitBtn.disabled = false;
        }
    });

    el.btnLogout.addEventListener("click", async () => {
        try {
            await util.auth.logout();
        } catch (err) {
            toast(`Sign out failed: ${err.message}`, "error");
            return;
        }
        el.btnLogout.hidden = true;
        el.loginPass.value = "";
        showLogin("Signed out.");
    });

    // --- Selection & Filtering ---
    function getActionIds() {
        if (state.selected.size > 0) return [...state.selected];
        return state.activeId ? [state.activeId] : [];
    }

    function filterMatches(t, filter) {
        switch (filter) {
            case "downloading": return t.status === 3 || t.status === 4 || (t.status > 0 && (t.percentDone || 0) < 1);
            case "seeding": return t.status === 5 || t.status === 6 || (t.status > 0 && (t.percentDone || 0) >= 1);
            case "stopped": return t.status === 0;
            default: return true;
        }
    }

    function getVisibleTorrents() {
        const q = state.search.trim().toLowerCase();
        const list = state.torrents.filter(t => {
            if (!filterMatches(t, state.filter)) return false;
            if (!q) return true;
            return (t.name || "").toLowerCase().includes(q) ||
                (t.hashString || "").toLowerCase().includes(q);
        });
        const { col, asc } = state.sort.torrents;
        const dir = asc ? 1 : -1;
        list.sort((a, b) => {
            const av = sortVal(a, col);
            const bv = sortVal(b, col);
            if (typeof av === "string" || typeof bv === "string") {
                return String(av).localeCompare(String(bv)) * dir;
            }
            return ((av || 0) - (bv || 0)) * dir;
        });
        return list;
    }

    function sortVal(t, col) {
        switch (col) {
            case "ratio": return t.downloadedEver > 0 ? t.uploadedEver / t.downloadedEver : (t.uploadedEver > 0 ? 1e9 : 0);
            case "peers": return (t.peers || []).length;
            case "eta": return t.rateDownload > 0 ? ((t.totalSize || 0) * (1 - (t.percentDone || 0))) / t.rateDownload : 1e15;
            default: return t[col] ?? 0;
        }
    }

    function updateFilterCounts() {
        ["all", "downloading", "seeding", "stopped"].forEach(f => {
            const span = el.filterTabs.querySelector(`[data-count="${f}"]`);
            if (span) span.textContent = String(state.torrents.filter(t => filterMatches(t, f)).length);
        });
    }

    function updateActionButtons() {
        const ids = getActionIds();
        const enabled = ids.length > 0;
        el.btnStart.disabled = !enabled;
        el.btnPause.disabled = !enabled;
        el.btnVerify.disabled = !enabled;
        el.btnReannounce.disabled = !enabled;
        el.btnCopyMagnet.disabled = !enabled;
        el.btnDelete.disabled = !enabled;
        el.toolbar.classList.toggle("has-selection", enabled);
    }

    // --- Rendering ---
    function renderHeaderStats() {
        const stats = state.sessionStats?.["current-stats"];
        if (stats) {
            el.statDown.textContent = `\u2193 ${util.fmt.speed(stats.downloadSpeed)}`;
            el.statDownTotal.textContent = `(${util.fmt.size(stats.downloadedBytes)})`;
            el.statUp.textContent = `\u2191 ${util.fmt.speed(stats.uploadSpeed)}`;
            el.statUpTotal.textContent = `(${util.fmt.size(stats.uploadedBytes)})`;
        }
        if (state.session) {
            const free = state.session["download-dir-free-space"];
            if (Number.isFinite(free) && free >= 0) {
                el.statDiskPill.hidden = false;
                el.statDisk.textContent = util.fmt.size(free);
            }
            const dhtOn = Boolean(state.session["dht-enabled"]);
            el.btnDhtToggle.hidden = false;
            el.btnDhtToggle.textContent = dhtOn ? "DHT: On" : "DHT: Off";
        }
        if (state.dhtStats?.supported) {
            el.statDhtPill.hidden = false;
            el.statDht.textContent = `${state.dhtStats.numNodes || 0} nodes / ${state.dhtStats.numTorrents || 0} hashes`;
        } else {
            el.statDhtPill.hidden = true;
        }
        el.btnLogout.hidden = !util.auth.signedIn;
    }

    function renderTorrentsTable() {
        updateFilterCounts();
        updateActionButtons();
        const rows = getVisibleTorrents();

        if (!rows.length) {
            const empty = document.createElement("div");
            empty.className = "empty-state";
            const h3 = document.createElement("h3");
            h3.textContent = state.torrents.length ? "No matching torrents" : "No torrents yet";
            const p = document.createElement("p");
            p.textContent = state.torrents.length
                ? "Try clearing your search or switching the status filter."
                : "Drop .torrent files anywhere on this page, click '+ .torrent', or add a magnet link.";
            empty.append(h3, p);
            el.torrents.replaceChildren(empty);
            return;
        }

        const cols = [
            { key: "check", label: "", sortable: false, cls: "col-check" },
            { key: "id", label: "#", sortable: true, cls: "col-num" },
            { key: "name", label: "Name", sortable: true },
            { key: "totalSize", label: "Size", sortable: true, cls: "col-num" },
            { key: "percentDone", label: "Progress", sortable: true },
            { key: "status", label: "Status", sortable: true },
            { key: "rateDownload", label: "Down", sortable: true, cls: "col-num" },
            { key: "rateUpload", label: "Up", sortable: true, cls: "col-num" },
            { key: "ratio", label: "Ratio", sortable: true, cls: "col-num" },
            { key: "eta", label: "ETA", sortable: true, cls: "col-num" },
            { key: "peers", label: "Peers", sortable: true, cls: "col-num" }
        ];

        const table = document.createElement("table");
        table.className = "data-table";
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");

        for (const c of cols) {
            const th = document.createElement("th");
            if (c.cls) th.className = c.cls;
            if (c.key === "check") {
                const cb = document.createElement("input");
                cb.type = "checkbox";
                cb.checked = rows.length > 0 && rows.every(r => state.selected.has(r.id));
                cb.title = "Select all visible";
                cb.addEventListener("change", () => {
                    if (cb.checked) rows.forEach(r => state.selected.add(r.id));
                    else rows.forEach(r => state.selected.delete(r.id));
                    renderTorrentsTable();
                });
                th.appendChild(cb);
            } else {
                const isSorted = state.sort.torrents.col === c.key;
                const arrow = isSorted ? (state.sort.torrents.asc ? " \u25B4" : " \u25BE") : "";
                th.textContent = c.label + arrow;
                if (c.sortable) {
                    th.classList.add("sortable");
                    th.addEventListener("click", () => {
                        if (state.sort.torrents.col === c.key) state.sort.torrents.asc = !state.sort.torrents.asc;
                        else { state.sort.torrents.col = c.key; state.sort.torrents.asc = true; }
                        renderTorrentsTable();
                    });
                }
            }
            htr.appendChild(th);
        }
        thead.appendChild(htr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const t of rows) {
            const tr = document.createElement("tr");
            tr.className = "torrent-row";
            tr.dataset.id = String(t.id);
            if (state.selected.has(t.id)) tr.classList.add("selected");
            if (state.activeId === t.id) tr.classList.add("active-detail");

            // Checkbox
            const tdCheck = document.createElement("td");
            tdCheck.className = "col-check";
            const cb = document.createElement("input");
            cb.type = "checkbox";
            cb.checked = state.selected.has(t.id);
            cb.addEventListener("click", ev => ev.stopPropagation());
            cb.addEventListener("change", () => {
                if (cb.checked) state.selected.add(t.id);
                else state.selected.delete(t.id);
                renderTorrentsTable();
            });
            tdCheck.appendChild(cb);
            tr.appendChild(tdCheck);

            // ID
            const tdId = document.createElement("td");
            tdId.className = "col-num stat-muted";
            tdId.textContent = String(t.id);
            tr.appendChild(tdId);

            // Name
            const tdName = document.createElement("td");
            const nameDiv = document.createElement("div");
            nameDiv.className = "torrent-name";
            nameDiv.textContent = t.name || t.hashString || `Torrent #${t.id}`;
            tdName.appendChild(nameDiv);
            if (t.errorString) {
                const errDiv = document.createElement("div");
                errDiv.className = "torrent-meta-sub";
                errDiv.style.color = "var(--red)";
                errDiv.textContent = t.errorString;
                tdName.appendChild(errDiv);
            }
            tr.appendChild(tdName);

            // Size
            const tdSize = document.createElement("td");
            tdSize.className = "col-num";
            tdSize.textContent = util.fmt.size(t.totalSize);
            tr.appendChild(tdSize);

            // Progress
            const tdProg = document.createElement("td");
            const pct = Math.max(0, Math.min(100, (t.percentDone || 0) * 100));
            const wrap = document.createElement("div");
            wrap.className = "progress-wrap";
            const track = document.createElement("div");
            track.className = "progress-track";
            const fill = document.createElement("div");
            fill.className = "progress-fill";
            if (t.status === 0) fill.classList.add("stopped");
            else if (t.status === 1 || t.status === 2) fill.classList.add("checking");
            else if (pct >= 100) fill.classList.add("done");
            fill.style.width = `${pct.toFixed(1)}%`;
            track.appendChild(fill);
            const lbl = document.createElement("span");
            lbl.className = "progress-label";
            lbl.textContent = `${pct.toFixed(1)}%`;
            wrap.append(track, lbl);
            tdProg.appendChild(wrap);
            tr.appendChild(tdProg);

            // Status
            const tdStatus = document.createElement("td");
            const st = util.fmt.status(t);
            const badge = document.createElement("span");
            badge.className = `badge ${st.cls}`;
            badge.textContent = st.label;
            tdStatus.appendChild(badge);
            tr.appendChild(tdStatus);

            // Down
            const tdDown = document.createElement("td");
            tdDown.className = "col-num";
            if (t.rateDownload > 0) tdDown.classList.add("stat-down");
            else tdDown.classList.add("stat-muted");
            tdDown.textContent = util.fmt.speed(t.rateDownload);
            tr.appendChild(tdDown);

            // Up
            const tdUp = document.createElement("td");
            tdUp.className = "col-num";
            if (t.rateUpload > 0) tdUp.classList.add("stat-up");
            else tdUp.classList.add("stat-muted");
            tdUp.textContent = util.fmt.speed(t.rateUpload);
            tr.appendChild(tdUp);

            // Ratio
            const tdRatio = document.createElement("td");
            tdRatio.className = "col-num";
            tdRatio.textContent = util.fmt.ratio(t.downloadedEver, t.uploadedEver);
            tr.appendChild(tdRatio);

            // ETA
            const tdEta = document.createElement("td");
            tdEta.className = "col-num stat-muted";
            tdEta.textContent = util.fmt.eta(t);
            tr.appendChild(tdEta);

            // Peers
            const tdPeers = document.createElement("td");
            tdPeers.className = "col-num";
            tdPeers.textContent = String((t.peers || []).length);
            tr.appendChild(tdPeers);

            tbody.appendChild(tr);
        }

        table.appendChild(tbody);
        el.torrents.replaceChildren(table);
    }

    function renderDetails() {
        const t = state.torrents.find(x => x.id === state.activeId);
        if (!t) {
            el.details.hidden = true;
            return;
        }
        el.details.hidden = false;

        const header = document.createElement("div");
        header.className = "details-header";
        const title = document.createElement("div");
        title.className = "details-title";
        title.textContent = `#${t.id} — ${t.name || t.hashString}`;
        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.className = "btn-icon";
        closeBtn.textContent = "\u00D7";
        closeBtn.title = "Close details (Esc)";
        closeBtn.addEventListener("click", () => {
            state.activeId = null;
            el.details.hidden = true;
            renderTorrentsTable();
        });
        header.append(title, closeBtn);

        const tabsBar = document.createElement("div");
        tabsBar.className = "details-tabs";
        const tabs = [
            { key: "overview", label: "Overview" },
            { key: "files", label: `Files (${(t.files || []).length})` },
            { key: "peers", label: `Peers (${(t.peers || []).length})` },
            { key: "trackers", label: `Trackers (${(t.trackerStats || t.trackers || []).length})` }
        ];
        for (const tab of tabs) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = `detail-tab${state.detailTab === tab.key ? " active" : ""}`;
            btn.textContent = tab.label;
            btn.addEventListener("click", () => {
                state.detailTab = tab.key;
                renderDetails();
            });
            tabsBar.appendChild(btn);
        }

        const body = document.createElement("div");
        body.className = "details-body";

        if (state.detailTab === "overview") renderOverviewTab(body, t);
        else if (state.detailTab === "files") renderFilesTab(body, t);
        else if (state.detailTab === "peers") renderPeersTab(body, t);
        else if (state.detailTab === "trackers") renderTrackersTab(body, t);

        el.details.replaceChildren(header, tabsBar, body);
    }

    function renderOverviewTab(container, t) {
        const grid = document.createElement("div");
        grid.className = "kv-grid";
        const items = [
            ["InfoHash", t.hashString || "—", true],
            ["Total Size", util.fmt.size(t.totalSize)],
            ["Valid Have", `${util.fmt.size(t.haveValid)} (${((t.percentDone || 0) * 100).toFixed(2)}%)`],
            ["Downloaded", util.fmt.size(t.downloadedEver)],
            ["Uploaded", util.fmt.size(t.uploadedEver)],
            ["Share Ratio", util.fmt.ratio(t.downloadedEver, t.uploadedEver)],
            ["Download Speed", util.fmt.speed(t.rateDownload)],
            ["Upload Speed", util.fmt.speed(t.rateUpload)],
            ["Download Dir", state.session?.["download-dir"] || "—", true]
        ];
        for (const [k, v, isMono] of items) {
            const box = document.createElement("div");
            box.className = "kv-item";
            const lbl = document.createElement("span");
            lbl.className = "kv-label";
            lbl.textContent = k;
            const val = document.createElement("span");
            val.className = isMono ? "kv-value mono" : "kv-value";
            val.textContent = v;
            box.append(lbl, val);
            grid.appendChild(box);
        }
        container.appendChild(grid);

        if (t.magnetLink) {
            const magRow = document.createElement("div");
            magRow.className = "inline-form";
            const magInp = document.createElement("input");
            magInp.type = "text";
            magInp.readOnly = true;
            magInp.className = "mono";
            magInp.value = t.magnetLink;
            const magBtn = document.createElement("button");
            magBtn.type = "button";
            magBtn.textContent = "Copy Magnet";
            magBtn.addEventListener("click", async () => {
                if (await util.copy.text(t.magnetLink)) toast("Magnet link copied", "success");
            });
            magRow.append(magInp, magBtn);
            container.appendChild(magRow);
        }

        const pieces = util.bitfield.pieces(t.pieceCount, t.pieces, t.piecesAvailable);
        if (pieces.length) {
            const pbox = document.createElement("div");
            pbox.className = "piece-map-box";
            const phead = document.createElement("div");
            phead.className = "piece-map-head";
            const st = util.bitfield.stats(pieces);
            const info = document.createElement("span");
            info.textContent = `Pieces: ${t.pieceCount} \u00D7 ${util.fmt.size(t.pieceSize)} — Have: ${st.have}, Available: ${st.avail}, Unavailable: ${st.missing}`;
            const toggleBtn = document.createElement("button");
            toggleBtn.type = "button";
            toggleBtn.textContent = state.bitfieldGrid ? "Bar view" : "Grid view";
            toggleBtn.addEventListener("click", () => {
                state.bitfieldGrid = !state.bitfieldGrid;
                renderDetails();
            });
            phead.append(info, toggleBtn);
            const canvas = util.bitfield.draw(pieces, Math.max(300, el.details.clientWidth - 52), state.bitfieldGrid);
            canvas.addEventListener("click", () => {
                state.bitfieldGrid = !state.bitfieldGrid;
                renderDetails();
            });
            pbox.append(phead, canvas);
            container.appendChild(pbox);
        }
    }

    function renderFilesTab(container, t) {
        const files = (t.files || []).map((f, idx) => ({
            name: f.name || `File #${idx + 1}`,
            length: f.length || 0,
            bytesCompleted: f.bytesCompleted ?? t.fileStats?.[idx]?.bytesCompleted ?? 0
        }));
        if (!files.length) {
            const p = document.createElement("p");
            p.className = "hint";
            p.textContent = "No file metadata available yet.";
            container.appendChild(p);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const table = document.createElement("table");
        table.className = "data-table";
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");
        ["File", "Size", "Completed", "Progress"].forEach((label, idx) => {
            const th = document.createElement("th");
            if (idx === 1 || idx === 2) th.className = "col-num";
            th.textContent = label;
            htr.appendChild(th);
        });
        thead.appendChild(htr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const f of files) {
            const tr = document.createElement("tr");
            const pct = f.length > 0 ? Math.min(100, (f.bytesCompleted / f.length) * 100) : 100;

            const tdName = document.createElement("td");
            tdName.className = "mono";
            tdName.textContent = f.name;

            const tdSize = document.createElement("td");
            tdSize.className = "col-num";
            tdSize.textContent = util.fmt.size(f.length);

            const tdDone = document.createElement("td");
            tdDone.className = "col-num";
            tdDone.textContent = util.fmt.size(f.bytesCompleted);

            const tdProg = document.createElement("td");
            const pw = document.createElement("div");
            pw.className = "progress-wrap";
            const trk = document.createElement("div");
            trk.className = "progress-track";
            const fl = document.createElement("div");
            fl.className = `progress-fill${pct >= 100 ? " done" : ""}`;
            fl.style.width = `${pct.toFixed(1)}%`;
            trk.appendChild(fl);
            const lb = document.createElement("span");
            lb.className = "progress-label";
            lb.textContent = `${pct.toFixed(1)}%`;
            pw.append(trk, lb);
            tdProg.appendChild(pw);

            tr.append(tdName, tdSize, tdDone, tdProg);
            tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
    }

    function renderPeersTab(container, t) {
        const peers = t.peers || [];
        if (!peers.length) {
            const p = document.createElement("p");
            p.className = "hint";
            p.textContent = "No connected peers.";
            container.appendChild(p);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const table = document.createElement("table");
        table.className = "data-table";
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");
        ["Address", "Client", "Progress", "Down", "Up", "Flags"].forEach((label, idx) => {
            const th = document.createElement("th");
            if (idx >= 2 && idx <= 4) th.className = "col-num";
            th.textContent = label;
            htr.appendChild(th);
        });
        thead.appendChild(htr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const p of peers) {
            const tr = document.createElement("tr");
            const tdAddr = document.createElement("td");
            tdAddr.className = "mono";
            tdAddr.textContent = p.address || "—";

            const tdClient = document.createElement("td");
            tdClient.textContent = p.clientName || "Unknown";

            const tdProg = document.createElement("td");
            tdProg.className = "col-num";
            tdProg.textContent = `${((p.progress || 0) * 100).toFixed(1)}%`;

            const tdDown = document.createElement("td");
            tdDown.className = "col-num";
            if (p.rateToClient > 0) tdDown.classList.add("stat-down");
            tdDown.textContent = util.fmt.speed(p.rateToClient);

            const tdUp = document.createElement("td");
            tdUp.className = "col-num";
            if (p.rateToPeer > 0) tdUp.classList.add("stat-up");
            tdUp.textContent = util.fmt.speed(p.rateToPeer);

            const tdFlags = document.createElement("td");
            tdFlags.className = "mono stat-muted";
            tdFlags.textContent = p.flagStr || "";

            tr.append(tdAddr, tdClient, tdProg, tdDown, tdUp, tdFlags);
            tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
    }

    function renderTrackersTab(container, t) {
        const form = document.createElement("form");
        form.className = "inline-form";
        const inp = document.createElement("input");
        inp.type = "text";
        inp.placeholder = "http://tracker2.postman.i2p/announce.php";
        const btn = document.createElement("button");
        btn.type = "submit";
        btn.className = "btn-primary";
        btn.textContent = "+ Add Tracker";
        form.append(inp, btn);
        form.addEventListener("submit", async ev => {
            ev.preventDefault();
            const url = inp.value.trim();
            if (!url) return;
            await util.rpc.torrent.addTracker([t.id], url);
            inp.value = "";
            toast("Tracker added", "success");
            await refreshTorrents();
        });
        container.appendChild(form);

        const trackers = t.trackerStats || t.trackers || [];
        if (!trackers.length) {
            const p = document.createElement("p");
            p.className = "hint";
            p.textContent = "No trackers configured.";
            container.appendChild(p);
            return;
        }
        const wrap = document.createElement("div");
        wrap.className = "table-scroll";
        const table = document.createElement("table");
        table.className = "data-table";
        const thead = document.createElement("thead");
        const htr = document.createElement("tr");
        ["Tracker URL", "Status", "Seeders", "Leechers", "Last Announce"].forEach((label, idx) => {
            const th = document.createElement("th");
            if (idx === 2 || idx === 3) th.className = "col-num";
            th.textContent = label;
            htr.appendChild(th);
        });
        thead.appendChild(htr);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        for (const trk of trackers) {
            const tr = document.createElement("tr");
            const tdUrl = document.createElement("td");
            tdUrl.className = "mono";
            tdUrl.textContent = trk.announce || trk.host || "—";

            const tdStatus = document.createElement("td");
            tdStatus.textContent = trk.lastAnnounceResult || (trk.lastAnnounceSucceeded ? "OK" : "Pending");
            if (trk.lastAnnounceResult && trk.lastAnnounceResult !== "Success" && !trk.lastAnnounceSucceeded) {
                tdStatus.style.color = "var(--red)";
            }

            const tdSeed = document.createElement("td");
            tdSeed.className = "col-num";
            tdSeed.textContent = trk.seederCount >= 0 ? String(trk.seederCount) : "—";

            const tdLeech = document.createElement("td");
            tdLeech.className = "col-num";
            tdLeech.textContent = trk.leecherCount >= 0 ? String(trk.leecherCount) : "—";

            const tdTime = document.createElement("td");
            tdTime.className = "stat-muted";
            tdTime.textContent = util.fmt.relativeTime(trk.lastAnnounceTime);

            tr.append(tdUrl, tdStatus, tdSeed, tdLeech, tdTime);
            tbody.appendChild(tr);
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        container.appendChild(wrap);
    }

    // --- Actions ---
    async function runTorrentAction(type, ids) {
        if (!ids.length) return;
        if (type === "start") {
            await util.rpc.torrent.start(ids);
            toast(`Started ${ids.length} torrent(s)`, "success");
        } else if (type === "pause") {
            await util.rpc.torrent.stop(ids);
            toast(`Paused ${ids.length} torrent(s)`, "info");
        } else if (type === "verify") {
            await util.rpc.torrent.verify(ids);
            toast(`Verifying ${ids.length} torrent(s)`, "info");
        } else if (type === "reannounce") {
            await util.rpc.torrent.reannounce(ids);
            toast(`Reannounced ${ids.length} torrent(s)`, "info");
        } else if (type === "magnet") {
            const links = state.torrents
                .filter(t => ids.includes(t.id) && t.magnetLink)
                .map(t => t.magnetLink);
            if (links.length && await util.copy.text(links.join("\n"))) {
                toast(`Copied ${links.length} magnet link(s)`, "success");
            }
            return;
        } else if (type === "delete") {
            openDeleteModal(ids, false);
            return;
        } else if (type === "delete_files") {
            openDeleteModal(ids, true);
            return;
        }
        await refreshTorrents();
    }

    function openDeleteModal(ids, withFiles) {
        state.pendingDeleteIds = [...ids];
        const targets = state.torrents.filter(t => ids.includes(t.id));
        el.deleteSummary.textContent = `Remove ${targets.length} torrent${targets.length === 1 ? "" : "s"}?`;
        el.deleteList.textContent = targets.map(t => `#${t.id}  ${t.name || t.hashString}`).join("\n");
        el.deleteWithFiles.checked = Boolean(withFiles);
        openModal(el.deleteModal);
    }

    el.deleteConfirmBtn.addEventListener("click", async () => {
        const ids = state.pendingDeleteIds;
        const withFiles = el.deleteWithFiles.checked;
        closeModal(el.deleteModal);
        if (!ids.length) return;
        await util.rpc.torrent.remove(ids, withFiles);
        ids.forEach(id => state.selected.delete(id));
        if (ids.includes(state.activeId)) {
            state.activeId = null;
            el.details.hidden = true;
        }
        toast(`Removed ${ids.length} torrent(s)${withFiles ? " and local files" : ""}`, "success");
        await refreshTorrents();
    });

    async function uploadTorrentFiles(fileList) {
        const files = [...fileList].filter(f => f.name.toLowerCase().endsWith(".torrent") || !f.name.includes("."));
        if (!files.length) return;
        let added = 0;
        for (const file of files) {
            const bytes = new Uint8Array(await file.arrayBuffer());
            let bin = "";
            const chunk = 0x8000;
            for (let i = 0; i < bytes.length; i += chunk) {
                bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
            }
            const res = await util.rpc.torrent.addFile(btoa(bin));
            if (res?.result === "success") added++;
            else toast(`${file.name}: ${res?.result || "Failed"}`, "error");
        }
        if (added) toast(`Added ${added} torrent file(s)`, "success");
        await refreshTorrents();
    }

    // --- Event wiring ---
    el.errorDismiss.addEventListener("click", () => showError());
    el.btnTheme.addEventListener("click", () => {
        applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
    });

    el.btnAddFile = $("btn-add-file");
    el.btnAddFile.addEventListener("click", () => el.fileDialog.click());
    el.fileDialog.addEventListener("change", async ev => {
        await uploadTorrentFiles(ev.target.files);
        ev.target.value = "";
    });

    $("btn-add-magnet").addEventListener("click", () => {
        el.magnetInput.value = "";
        openModal(el.magnetModal);
        el.magnetInput.focus();
    });

    el.magnetForm.addEventListener("submit", async ev => {
        ev.preventDefault();
        const items = el.magnetInput.value.split(/[\r\n\s]+/).map(s => s.trim()).filter(Boolean);
        if (!items.length) return;
        closeModal(el.magnetModal);
        let added = 0;
        for (const item of items) {
            const res = await util.rpc.torrent.addUrl(item);
            if (res?.result === "success") added++;
            else toast(`Failed: ${res?.result || item}`, "error");
        }
        if (added) toast(`Added ${added} torrent(s)`, "success");
        await refreshTorrents();
    });

    el.btnStart.addEventListener("click", () => runTorrentAction("start", getActionIds()));
    el.btnPause.addEventListener("click", () => runTorrentAction("pause", getActionIds()));
    el.btnVerify.addEventListener("click", () => runTorrentAction("verify", getActionIds()));
    el.btnReannounce.addEventListener("click", () => runTorrentAction("reannounce", getActionIds()));
    el.btnCopyMagnet.addEventListener("click", () => runTorrentAction("magnet", getActionIds()));
    el.btnDelete.addEventListener("click", () => runTorrentAction("delete", getActionIds()));

    $("btn-refresh").addEventListener("click", () => refreshAll());
    el.refreshSelect.addEventListener("change", () => {
        state.refreshMs = Number(el.refreshSelect.value) || 0;
        startPolling();
    });

    el.btnDhtToggle.addEventListener("click", async () => {
        const next = !state.session?.["dht-enabled"];
        await util.rpc.session.set({ "dht-enabled": next });
        toast(`DHT ${next ? "enabled" : "disabled"}`, "info");
        await refreshSession();
        await refreshDht();
    });

    el.statDhtPill.addEventListener("click", async () => {
        const res = await util.rpc.dht.hashes();
        const hashes = res?.arguments?.torrentHashes || [];
        if (!hashes.length) {
            toast("No DHT hashes recorded yet", "info");
            return;
        }
        const known = [], unknown = [];
        for (const h of hashes) {
            const t = state.torrents.find(x => (x.hashString || "").toLowerCase() === h.toLowerCase());
            if (t) known.push(`#${t.id}  ${h}  (${t.name})`);
            else unknown.push(h);
        }
        const parts = [];
        if (known.length) parts.push(`Known (${known.length}):\n${known.join("\n")}`);
        if (unknown.length) parts.push(`Other DHT peers (${unknown.length}):\n${unknown.join("\n")}`);
        el.dhtHashesContent.textContent = parts.join("\n\n");
        openModal(el.dhtModal);
    });

    $("dht-copy-btn").addEventListener("click", async () => {
        if (await util.copy.text(el.dhtHashesContent.textContent)) toast("DHT hashes copied", "success");
    });

    // RPC & Password Utility modal
    $("btn-rpc-info").addEventListener("click", () => {
        const rpcUrl = util.rpc.fullEndpointUrl();
        const u = new URL(rpcUrl);
        el.rpcUrlDisplay.value = rpcUrl;
        el.rpcCliExample.textContent =
            `# List torrents via transmission-remote\n` +
            `transmission-remote ${u.host} --auth user:pass -l\n\n` +
            `# Or with curl\n` +
            `curl -u user:pass -H "Content-Type: application/json" \\\n` +
            `  -d '{"method":"session-stats"}' ${rpcUrl}`;
        openModal(el.rpcModal);
    });

    $("copy-rpc-url").addEventListener("click", async () => {
        if (await util.copy.text(el.rpcUrlDisplay.value)) toast("RPC URL copied", "success");
    });

    $("pwgen-random").addEventListener("click", () => {
        if (!el.pwgenUser.value.trim()) el.pwgenUser.value = "i2p";
        el.pwgenPass.value = util.auth.randomPassword(24);
    });

    $("pwgen-hash").addEventListener("click", async () => {
        const user = el.pwgenUser.value.trim() || "i2p";
        const pass = el.pwgenPass.value;
        if (!pass) {
            toast("Enter or generate a password first", "error");
            return;
        }
        const salt = util.auth.randomHex(8);
        const hash = await util.auth.sha256Hex(salt + pass);
        el.pwgenOutput.textContent =
            `rpcauth = true\n` +
            `rpcuser = ${user}\n` +
            `rpcpass = sha256:${salt}:${hash}`;
        el.pwgenOutputWrap.hidden = false;
    });

    $("pwgen-copy-conf").addEventListener("click", async () => {
        if (await util.copy.text(el.pwgenOutput.textContent)) toast("tunnels.conf snippet copied", "success");
    });

    $("pwgen-copy-pass").addEventListener("click", async () => {
        if (await util.copy.text(el.pwgenPass.value)) toast("Password copied", "success");
    });

    // Filter & Search
    el.filterTabs.addEventListener("click", ev => {
        const btn = ev.target.closest("[data-filter]");
        if (!btn) return;
        state.filter = btn.dataset.filter;
        el.filterTabs.querySelectorAll(".filter-tab").forEach(b => b.classList.toggle("active", b === btn));
        renderTorrentsTable();
    });

    el.searchInput.addEventListener("input", () => {
        state.search = el.searchInput.value;
        renderTorrentsTable();
    });

    // Table clicks & context menu
    el.torrents.addEventListener("click", ev => {
        if (ev.target.closest("input, button, a, th")) return;
        const row = ev.target.closest("tr.torrent-row");
        if (!row) return;
        const id = Number(row.dataset.id);
        if (!id) return;

        if (ev.shiftKey && state.activeId) {
            const visible = getVisibleTorrents().map(t => t.id);
            const a = visible.indexOf(state.activeId);
            const b = visible.indexOf(id);
            if (a !== -1 && b !== -1) {
                const slice = visible.slice(Math.min(a, b), Math.max(a, b) + 1);
                slice.forEach(x => state.selected.add(x));
            }
        } else if (ev.ctrlKey || ev.metaKey) {
            if (state.selected.has(id)) state.selected.delete(id);
            else state.selected.add(id);
        }
        state.activeId = id;
        renderTorrentsTable();
        renderDetails();
    });

    el.torrents.addEventListener("contextmenu", ev => {
        const row = ev.target.closest("tr.torrent-row");
        if (!row) return;
        const id = Number(row.dataset.id);
        const torrent = state.torrents.find(t => t.id === id);
        if (!torrent) return;
        ev.preventDefault();

        state.activeId = id;
        const ids = state.selected.has(id) ? [...state.selected] : [id];
        const multi = ids.length > 1;
        const targets = state.torrents.filter(t => ids.includes(t.id));

        el.rcm.replaceChildren();
        const addItem = (action, label, danger = false) => {
            const div = document.createElement("div");
            div.dataset.action = action;
            if (danger) div.className = "danger";
            div.textContent = label;
            el.rcm.appendChild(div);
        };
        const addSep = () => el.rcm.appendChild(document.createElement("hr"));

        if (targets.some(t => t.status === 0)) addItem("start", multi ? `Start selected (${ids.length})` : "Start");
        if (targets.some(t => t.status > 0)) {
            addItem("pause", multi ? `Pause selected (${ids.length})` : "Pause");
            addItem("reannounce", multi ? "Reannounce selected" : "Reannounce");
        }
        addItem("verify", multi ? "Verify selected" : "Verify pieces");
        addSep();
        addItem("magnet", multi ? "Copy magnet links" : "Copy magnet link");
        addSep();
        addItem("delete", multi ? `Remove selected (${ids.length})` : "Remove", true);
        addItem("delete_files", multi ? "Remove selected + files" : "Remove + local files", true);

        el.rcm.dataset.ids = JSON.stringify(ids);
        el.rcm.hidden = false;
        el.rcm.style.left = `${ev.clientX}px`;
        el.rcm.style.top = `${ev.clientY}px`;
        const rect = el.rcm.getBoundingClientRect();
        if (rect.right > window.innerWidth - 6) el.rcm.style.left = `${Math.max(6, window.innerWidth - rect.width - 6)}px`;
        if (rect.bottom > window.innerHeight - 6) el.rcm.style.top = `${Math.max(6, window.innerHeight - rect.height - 6)}px`;

        renderTorrentsTable();
        renderDetails();
    });

    el.rcm.addEventListener("click", async ev => {
        const item = ev.target.closest("[data-action]");
        if (!item) return;
        const ids = JSON.parse(el.rcm.dataset.ids || "[]");
        el.rcm.hidden = true;
        await runTorrentAction(item.dataset.action, ids);
    });

    document.addEventListener("click", ev => {
        if (!el.rcm.contains(ev.target)) el.rcm.hidden = true;
    });

    // Drag & drop .torrent files
    let dragDepth = 0;
    window.addEventListener("dragenter", ev => {
        if (ev.dataTransfer?.types?.includes("Files")) {
            dragDepth++;
            el.dropOverlay.hidden = false;
        }
    });
    window.addEventListener("dragover", ev => {
        if (ev.dataTransfer?.types?.includes("Files")) ev.preventDefault();
    });
    window.addEventListener("dragleave", () => {
        dragDepth = Math.max(0, dragDepth - 1);
        if (dragDepth === 0) el.dropOverlay.hidden = true;
    });
    window.addEventListener("drop", async ev => {
        ev.preventDefault();
        dragDepth = 0;
        el.dropOverlay.hidden = true;
        if (ev.dataTransfer?.files?.length) await uploadTorrentFiles(ev.dataTransfer.files);
    });

    // Keyboard shortcuts (ignored when typing in inputs/modals)
    document.addEventListener("keydown", async ev => {
        if (ev.key === "Escape") {
            if (!el.rcm.hidden) { el.rcm.hidden = true; return; }
            for (const m of closableModals()) {
                if (m.open) { closeModal(m); return; }
            }
            if (state.selected.size > 0) { state.selected.clear(); renderTorrentsTable(); return; }
            if (state.activeId) { state.activeId = null; el.details.hidden = true; renderTorrentsTable(); }
            return;
        }
        if (state.authLocked) return;
        if (ev.target.closest("input, textarea, select") || anyModalOpen() || el.loginModal.open) {
            return;
        }

        const ctrl = ev.ctrlKey || ev.metaKey;
        const ids = getActionIds();
        if (ctrl && ev.code === "KeyA") {
            ev.preventDefault();
            getVisibleTorrents().forEach(t => state.selected.add(t.id));
            renderTorrentsTable();
        } else if (ctrl && ev.code === "KeyC" && ids.length) {
            ev.preventDefault();
            await runTorrentAction("magnet", ids);
        } else if (ev.code === "KeyS" && ids.length) {
            ev.preventDefault();
            await runTorrentAction("start", ids);
        } else if (ev.code === "KeyP" && ids.length) {
            ev.preventDefault();
            await runTorrentAction("pause", ids);
        } else if (ev.code === "KeyV" && ids.length) {
            ev.preventDefault();
            await runTorrentAction("verify", ids);
        } else if (ev.code === "KeyR" && ids.length) {
            ev.preventDefault();
            await runTorrentAction("reannounce", ids);
        } else if (ev.code === "Delete" && ids.length) {
            ev.preventDefault();
            openDeleteModal(ids, ev.shiftKey || ctrl);
        }
    });

    // --- Polling ---
    async function refreshSession() {
        const res = await util.rpc.session.get();
        if (res?.arguments) {
            state.session = res.arguments;
            renderHeaderStats();
        }
    }

    async function refreshStats() {
        const res = await util.rpc.session.stats();
        if (res?.arguments) {
            state.sessionStats = res.arguments;
            renderHeaderStats();
        }
    }

    async function refreshDht() {
        const res = await util.rpc.dht.stats();
        if (res?.arguments) {
            state.dhtStats = res.arguments;
            renderHeaderStats();
        }
    }

    async function refreshTorrents() {
        const res = await util.rpc.torrent.get();
        if (res?.result !== "success") {
            showError("RPC returned error", JSON.stringify(res));
            return;
        }
        showError();
        state.torrents = res.arguments?.torrents || [];
        const existingIds = new Set(state.torrents.map(t => t.id));
        for (const id of [...state.selected]) {
            if (!existingIds.has(id)) state.selected.delete(id);
        }
        if (state.activeId && !existingIds.has(state.activeId)) {
            state.activeId = null;
        }
        renderTorrentsTable();
        renderDetails();
    }

    async function refreshAll() {
        if (state.authLocked) return;
        try {
            await refreshTorrents();
            await Promise.all([refreshStats(), refreshDht(), refreshSession()]);
        } catch (err) {
            if (err.status !== 401) {
                showError(`RPC request failed: ${err.message}`, err.details || "");
            }
        }
    }

    function stopPolling() {
        if (state.timer) {
            clearInterval(state.timer);
            state.timer = null;
        }
    }

    function startPolling() {
        stopPolling();
        if (state.refreshMs > 0 && !state.authLocked) {
            state.timer = setInterval(() => {
                if (!document.hidden && !state.authLocked) {
                    refreshTorrents().then(refreshStats).catch(() => {});
                }
            }, state.refreshMs);
        }
    }

    // Boot
    // Closed dialogs stay out of the document: Bitwarden moves its inline menu to the top once per
    // <dialog> it finds, open or not, and with several of them it reports the page as interfering
    closableModals().forEach(modal => modal.remove());
    initTheme();
    el.tunnelBadge.textContent = window.location.pathname.replace(/\/web\/?$/, "") || "/rpc";
    util.auth.status()
        .then(() => { el.btnLogout.hidden = !util.auth.signedIn; })
        .catch(() => {})
        .finally(() => refreshAll().then(startPolling));
})();
