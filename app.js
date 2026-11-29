/* CRA Desk — EU Cyber Resilience Act Compliance Platform (Client-Side Engine) */

const CLIENT_PROFILES = {
  alpen: {
    name: "AlpenSense GmbH",
    product: "AlpenGate M400 Industrial Modbus/MQTT Gateway",
    versions: "v2.1.0 through v2.4.2",
    csirt: "DE-BSI-CERT-Bund",
    category: "class1_net",
    supportYears: 5,
    budget: 48000,
    annexStatuses: ["ready", "ready", "ready", "in_progress", "in_progress", "in_progress", "missing", "missing"]
  },
  nordic: {
    name: "NordicDrive B.V.",
    product: "VoltLink AC-22 Smart EV Charger Controller",
    versions: "v1.4.0 through v1.6.1",
    csirt: "NL-NCSC",
    category: "default",
    supportYears: 7,
    budget: 36000,
    annexStatuses: ["ready", "in_progress", "ready", "ready", "missing", "missing", "in_progress", "missing"]
  },
  custom: {
    name: "European Embedded OEM GmbH",
    product: "Connected Industrial Controller X1",
    versions: "v1.0.0",
    csirt: "DE-BSI-CERT-Bund",
    category: "default",
    supportYears: 5,
    budget: 30000,
    annexStatuses: ["in_progress", "missing", "missing", "missing", "missing", "missing", "missing", "missing"]
  }
};

const SAMPLE_CYCLONEDX = {
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  serialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
  version: 1,
  metadata: {
    timestamp: "2026-11-18T14:22:00Z",
    tools: [{ vendor: "Syft", name: "syft", version: "1.16.0" }],
    component: {
      type: "firmware",
      name: "alpengate-m400-firmware",
      version: "2.4.2",
      supplier: { name: "AlpenSense GmbH" }
    }
  },
  components: [
    {
      type: "library",
      name: "openssl",
      version: "3.0.12",
      supplier: { name: "OpenSSL Software Foundation" },
      purl: "pkg:generic/openssl@3.0.12",
      licenses: [{ license: { id: "Apache-2.0" } }],
      hashes: [{ alg: "SHA-256", content: "f93c9e8edde5e9166119de31755fc87b4aa6b289695a93f94a8cf5f57b1b42a1" }]
    },
    {
      type: "library",
      name: "curl",
      version: "8.4.0",
      supplier: { name: "cURL Project" },
      purl: "pkg:generic/curl@8.4.0",
      licenses: [{ license: { id: "curl" } }],
      hashes: [{ alg: "SHA-256", content: "816e41809c043ff285e8c0f06a7dfe81f667a8a782f1b43b8c02d7392e9d0e1a" }]
    },
    {
      type: "application",
      name: "busybox",
      version: "1.36.1",
      supplier: { name: "BusyBox Contributors" },
      purl: "pkg:generic/busybox@1.36.1",
      licenses: [{ license: { id: "GPL-2.0-only" } }],
      hashes: [{ alg: "SHA-256", content: "b8cc24c9574d809e7279c3be349795c5d5ceb6fdf19ca709f80cde50e47de314" }]
    },
    {
      type: "library",
      name: "mosquitto",
      version: "2.0.15",
      supplier: { name: "Eclipse Foundation" },
      purl: "pkg:generic/mosquitto@2.0.15",
      licenses: [{ license: { id: "EPL-2.0" } }],
      hashes: []
    },
    {
      type: "library",
      name: "mbedtls",
      version: "3.5.1",
      purl: "pkg:generic/mbedtls@3.5.1",
      licenses: [{ license: { id: "Apache-2.0" } }],
      hashes: [{ alg: "SHA-256", content: "1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e" }]
    },
    {
      type: "library",
      name: "libmodbus",
      version: "3.1.10",
      supplier: { name: "Stephane Raimbault" },
      purl: "pkg:generic/libmodbus@3.1.10",
      licenses: [{ license: { id: "LGPL-2.1-or-later" } }],
      hashes: [{ alg: "SHA-256", content: "72a81e7f93a8492c2e13c4f577e3d4d15f226996a711fb3f72a1527e91f103aa" }]
    },
    {
      type: "library",
      name: "dropbear",
      version: "2022.83",
      purl: "",
      licenses: [],
      hashes: []
    },
    {
      type: "library",
      name: "zlib",
      version: "1.3",
      supplier: { name: "Mark Adler" },
      purl: "pkg:generic/zlib@1.3",
      licenses: [{ license: { id: "Zlib" } }],
      hashes: [{ alg: "SHA-256", content: "ff0ba4c292013dbc27530b3a81e1f9a813cd39de01ca5e0f8bf355702efa593e" }]
    }
  ],
  dependencies: [
    { ref: "alpengate-m400-firmware", dependsOn: ["pkg:generic/openssl@3.0.12", "pkg:generic/curl@8.4.0", "pkg:generic/mosquitto@2.0.15", "pkg:generic/libmodbus@3.1.10"] }
  ]
};

const KNOWN_BASELINE_ADVISORIES = [
  {
    id: "CVE-2023-48795",
    component: "dropbear",
    version: "2022.83",
    severity: "HIGH (Terrapin SSH)",
    summary: "Prefix truncation attack on SSH binary packet protocol (Terrapin) affecting Dropbear prior to 2024.84.",
    url: "https://osv.dev/vulnerability/CVE-2023-48795"
  },
  {
    id: "CVE-2024-0727",
    component: "openssl",
    version: "3.0.12",
    severity: "MEDIUM",
    summary: "Malformed PKCS12 input triggers null pointer dereference (DoS) in OpenSSL 3.0.x prior to 3.0.13.",
    url: "https://osv.dev/vulnerability/CVE-2024-0727"
  },
  {
    id: "CVE-2023-46218",
    component: "curl",
    version: "8.4.0",
    severity: "MEDIUM",
    summary: "Cookie domain validation flaw in curl 8.4.0 allowing mixed-case PSL bypass; remediated in curl 8.5.0.",
    url: "https://osv.dev/vulnerability/CVE-2023-46218"
  }
];

const ANNEX_VII_SECTIONS = [
  {
    id: "sec1",
    ref: "Annex VII, Point 1",
    title: "General Product Description, Intended Purpose & Software Versions",
    desc: "Hardware/software architecture, network interfaces, firmware versioning scheme, and user security instructions.",
    note: "AlpenGate M400 v2.4.2 architecture spec and interface matrix attached."
  },
  {
    id: "sec2",
    ref: "Annex VII, Point 2",
    title: "Cybersecurity Risk Assessment (Article 13(2))",
    desc: "Threat model mapping product attack surfaces to all Annex I Part I essential cybersecurity requirements.",
    note: "STRIDE threat model mapped against Annex I Part I controls."
  },
  {
    id: "sec3",
    ref: "Annex VII, Point 3",
    title: "Support Period Determination (Minimum 5 Years)",
    desc: "Documented rationale for security update lifecycle duration and clear buyer end-of-support notice.",
    note: "5-year minimum patch commitment (2026-2031) signed off by engineering."
  },
  {
    id: "sec4",
    ref: "Annex VII, Point 4",
    title: "Software Bill of Materials (SBOM — Annex I Part II)",
    desc: "Machine-readable CycloneDX/SPDX SBOM covering top-level dependencies and BSI TR-03183-2 fields.",
    note: "CycloneDX 1.5 generated in CI; remediating missing SHA-256 on mosquitto & dropbear."
  },
  {
    id: "sec5",
    ref: "Annex VII, Point 5",
    title: "Vulnerability Handling & Article 14 ENISA Reporting Procedure",
    desc: "Coordinated Vulnerability Disclosure (CVD) policy, security.txt contact, and 24h/72h/14d ENISA SRP playbook.",
    note: "BSI CERT-Bund escalation workflow configured; tabletop dry run scheduled."
  },
  {
    id: "sec6",
    ref: "Annex VII, Point 6",
    title: "Applied Harmonized Standards & Technical Specifications",
    desc: "Applied standards (IEC 62443-4-2, ETSI EN 303 645, BSI TR-03183) or documented equivalence controls.",
    note: "Mapping IEC 62443-4-2 SL2 controls to CRA Annex I."
  },
  {
    id: "sec7",
    ref: "Annex VII, Point 7",
    title: "Verification, Penetration Test & Static Analysis Reports",
    desc: "Objective verification evidence proving essential requirements were met prior to EU market placement.",
    note: "External embedded firmware penetration test scheduled for Q1."
  },
  {
    id: "sec8",
    ref: "Annex VII, Point 8",
    title: "EU Declaration of Conformity (Annex V) & CE Marking Sign-Off",
    desc: "Signed EU DoC retained alongside the technical file for 10 years after placing on the market.",
    note: "Pending final SBOM SHA-256 completion and pentest sign-off."
  }
];

const DEFAULT_BRAND_SVG = `
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
    <path d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z" stroke="currentColor" stroke-width="2" stroke-linejoin="round"/>
    <path d="M12 6.5L16.5 9V15L12 17.5L7.5 15V9L12 6.5Z" fill="currentColor" opacity="0.22"/>
    <circle cx="12" cy="12" r="2.2" fill="currentColor"/>
  </svg>`;

let state = {
  clientKey: "alpen",
  sbomRaw: null,
  sbomParsed: null,
  sbomHash: "",
  advisories: [],
  annexState: []
};

async function sha256Hex(text) {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function downloadJson(filename, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function formatUtc(date) {
  return date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function updateCeCountdown() {
  const target = new Date("2027-12-11T00:00:00Z");
  const now = new Date();
  const days = Math.max(0, Math.ceil((target - now) / (1000 * 60 * 60 * 24)));
  const el = document.getElementById("ceCountdown");
  if (el) el.textContent = `11 Dec 2027 (${days} days)`;
}

function switchTab(tabId) {
  document.querySelectorAll(".tab-pill").forEach((b) => {
    const active = b.dataset.tab === tabId;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabId}`);
  });
}

function parseSbomDocument(json) {
  if (json.bomFormat === "CycloneDX" || Array.isArray(json.components)) {
    const components = (json.components || []).map((c) => {
      const supplier = c.supplier?.name || c.author || c.publisher || "";
      const sha256 = (c.hashes || []).find((h) => /sha-?256/i.test(h.alg || ""))?.content || "";
      const license =
        (c.licenses || [])
          .map((l) => l.license?.id || l.license?.name || l.expression || "")
          .filter(Boolean)
          .join(", ") || "";
      const purlOrCpe = c.purl || c.cpe || "";
      return {
        name: c.name || "",
        version: c.version || "",
        supplier,
        sha256,
        license,
        purl: c.purl || "",
        purlOrCpe
      };
    });

    const hasCreator = Boolean(
      json.metadata?.tools?.length ||
      json.metadata?.authors?.length ||
      json.metadata?.supplier?.name ||
      json.metadata?.component?.supplier?.name
    );
    const hasTimestamp = Boolean(json.metadata?.timestamp);
    const hasDeps = Array.isArray(json.dependencies) && json.dependencies.length > 0;

    return {
      format: `CycloneDX ${json.specVersion || "1.x"}`,
      hasCreator,
      hasTimestamp,
      hasDeps,
      components
    };
  }

  if (json.spdxVersion || Array.isArray(json.packages)) {
    const components = (json.packages || []).map((p) => {
      const supplier = p.supplier && p.supplier !== "NOASSERTION" ? p.supplier.replace(/^Organization:\s*/i, "") : "";
      const sha256 = (p.checksums || []).find((c) => /sha256/i.test(c.algorithm || ""))?.checksumValue || "";
      const license =
        p.licenseConcluded && p.licenseConcluded !== "NOASSERTION"
          ? p.licenseConcluded
          : p.licenseDeclared && p.licenseDeclared !== "NOASSERTION"
          ? p.licenseDeclared
          : "";
      const purlRef = (p.externalRefs || []).find((r) => r.referenceType === "purl")?.referenceLocator || "";
      const cpeRef = (p.externalRefs || []).find((r) => /cpe/i.test(r.referenceType || ""))?.referenceLocator || "";
      return {
        name: p.name || "",
        version: p.versionInfo || "",
        supplier,
        sha256,
        license,
        purl: purlRef,
        purlOrCpe: purlRef || cpeRef
      };
    });

    const hasCreator = Boolean(json.creationInfo?.creators?.length);
    const hasTimestamp = Boolean(json.creationInfo?.created);
    const hasDeps = Array.isArray(json.relationships) && json.relationships.length > 0;

    return {
      format: `SPDX ${json.spdxVersion || "2.x"}`,
      hasCreator,
      hasTimestamp,
      hasDeps,
      components
    };
  }

  throw new Error("Unrecognized JSON format. Please upload a CycloneDX or SPDX JSON SBOM.");
}

async function loadSbomObject(jsonObj, isSample = false) {
  const parsed = parseSbomDocument(jsonObj);
  state.sbomRaw = jsonObj;
  state.sbomParsed = parsed;
  state.sbomHash = await sha256Hex(JSON.stringify(jsonObj));

  state.advisories = KNOWN_BASELINE_ADVISORIES.filter((adv) =>
    parsed.components.some(
      (c) => c.name.toLowerCase() === adv.component && c.version === adv.version
    )
  );

  renderSbomAudit(isSample);
}

function renderSbomAudit(isSample = false) {
  const p = state.sbomParsed;
  if (!p) return;

  document.getElementById("sbomResults").classList.remove("hidden");
  document.getElementById("btnCheckOsv").disabled = false;
  document.getElementById("btnExportCsaf").disabled = false;
  document.getElementById("btnExportSbomAudit").disabled = false;

  const total = p.components.length || 1;
  const withVersion = p.components.filter((c) => c.version).length;
  const withSupplier = p.components.filter((c) => c.supplier).length;
  const withHash = p.components.filter((c) => c.sha256).length;
  const withLicense = p.components.filter((c) => c.license).length;
  const withPurl = p.components.filter((c) => c.purlOrCpe).length;

  const checks = [
    { label: "Document Creator / Tool Metadata", pass: p.hasCreator, detail: p.hasCreator ? "Present" : "Missing" },
    { label: "ISO-8601 Creation Timestamp", pass: p.hasTimestamp, detail: p.hasTimestamp ? "Present" : "Missing" },
    { label: "Top-Level Dependency Graph (CRA Annex I)", pass: p.hasDeps, detail: p.hasDeps ? "Present" : "Missing" },
    { label: "Component Versions", pass: withVersion === p.components.length, detail: `${withVersion}/${p.components.length}` },
    { label: "Component Supplier / Author", pass: withSupplier === p.components.length, detail: `${withSupplier}/${p.components.length}` },
    { label: "SHA-256 Cryptographic Hashes (BSI TR-03183-2)", pass: withHash === p.components.length, detail: `${withHash}/${p.components.length}` },
    { label: "SPDX License Identifiers", pass: withLicense === p.components.length, detail: `${withLicense}/${p.components.length}` },
    { label: "Machine-Readable PURL / CPE", pass: withPurl === p.components.length, detail: `${withPurl}/${p.components.length}` }
  ];

  const scoreParts = [
    p.hasCreator ? 1 : 0,
    p.hasTimestamp ? 1 : 0,
    p.hasDeps ? 1 : 0,
    withVersion / total,
    withSupplier / total,
    withHash / total,
    withLicense / total,
    withPurl / total
  ];
  const scorePct = Math.round((scoreParts.reduce((a, b) => a + b, 0) / scoreParts.length) * 100);

  document.getElementById("sbomFormat").textContent = p.format;
  document.getElementById("sbomCount").textContent = String(p.components.length);
  document.getElementById("sbomCompliancePct").textContent = `${scorePct}%`;
  document.getElementById("sbomHash").textContent = state.sbomHash.slice(0, 24) + "...";

  const kpiEl = document.getElementById("kpiSbomScore");
  kpiEl.textContent = `${scorePct}% (${p.components.length} pkgs)`;
  kpiEl.className = "mini-kpi-val " + (scorePct >= 90 ? "text-green" : scorePct >= 70 ? "text-amber" : "text-red");

  const listEl = document.getElementById("bsiChecksList");
  listEl.innerHTML = checks
    .map((chk) => {
      const cls = chk.pass ? "pill-pass" : "pill-warn";
      const txt = chk.pass ? `Pass (${chk.detail})` : `Gap (${chk.detail})`;
      return `<li class="check-item"><span>${escapeHtml(chk.label)}</span><span class="pill ${cls}">${escapeHtml(txt)}</span></li>`;
    })
    .join("");

  if (isSample) {
    document.getElementById("osvStatus").textContent =
      "Showing matched baseline advisories for sample firmware. Click 'Check Live CVEs (OSV.dev)' to query live public advisories.";
  }

  renderAdvisories();
  renderComponentsTable("");
}

function renderAdvisories() {
  const box = document.getElementById("cveList");
  if (!state.advisories.length) {
    box.innerHTML = `<div class="cve-card-clean">No known advisories matched in current scan. Run "Check Live CVEs (OSV.dev)" for a real-time lookup.</div>`;
    return;
  }

  box.innerHTML = state.advisories
    .map((adv, idx) => `
      <div class="cve-card">
        <div class="cve-head">
          <span class="cve-id mono">${escapeHtml(adv.id)} &middot; ${escapeHtml(adv.component)}@${escapeHtml(adv.version)}</span>
          <span class="pill pill-fail">${escapeHtml(adv.severity || "Advisory")}</span>
        </div>
        <div class="cve-desc">${escapeHtml(adv.summary)}</div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn-danger-pill" type="button" data-escalate-idx="${idx}">Draft 24h Article 14 Early Warning</button>
          ${adv.url ? `<a class="btn-ghost-sm" style="text-decoration:none;" href="${escapeHtml(adv.url)}" target="_blank" rel="noopener noreferrer">View on OSV.dev</a>` : ""}
        </div>
      </div>
    `)
    .join("");

  box.querySelectorAll("[data-escalate-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const adv = state.advisories[Number(btn.dataset.escalateIdx)];
      if (!adv) return;
      document.getElementById("fCve").value = `${adv.id} (${adv.component} ${adv.version})`;
      document.getElementById("fSummary").value = adv.summary;
      document.getElementById("fStage").value = "EARLY_WARNING_24H";
      setAwareNow();
      updateArticle14Preview();
      switchTab("article14");
    });
  });
}

function renderComponentsTable(filterText) {
  const p = state.sbomParsed;
  if (!p) return;
  const q = filterText.trim().toLowerCase();
  const tbody = document.getElementById("componentsTbody");

  const rows = p.components
    .map((c) => {
      const gaps = [];
      if (!c.supplier) gaps.push("Supplier");
      if (!c.sha256) gaps.push("SHA-256");
      if (!c.license) gaps.push("License");
      if (!c.purlOrCpe) gaps.push("PURL/CPE");
      return { ...c, gaps };
    })
    .filter((c) => {
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.version.toLowerCase().includes(q) ||
        c.purlOrCpe.toLowerCase().includes(q) ||
        c.gaps.join(" ").toLowerCase().includes(q)
      );
    });

  tbody.innerHTML = rows
    .map((c) => `
      <tr>
        <td><strong>${escapeHtml(c.name || "(unnamed)")}</strong></td>
        <td class="mono">${escapeHtml(c.version || "-")}</td>
        <td>${escapeHtml(c.supplier || "Missing")}</td>
        <td class="mono">${c.sha256 ? escapeHtml(c.sha256.slice(0, 12) + "...") : '<span class="pill pill-fail">Missing</span>'}</td>
        <td>${escapeHtml(c.license || "Missing")}</td>
        <td class="mono">${escapeHtml(c.purlOrCpe || "Missing")}</td>
        <td>${
          c.gaps.length
            ? c.gaps.map((g) => `<span class="pill pill-warn" style="margin-right:4px;">${escapeHtml(g)}</span>`).join("")
            : '<span class="pill pill-pass">Complete</span>'
        }</td>
      </tr>
    `)
    .join("");
}

async function checkLiveOsv() {
  if (!state.sbomParsed) return;
  const statusEl = document.getElementById("osvStatus");
  const btn = document.getElementById("btnCheckOsv");

  const queries = [];
  const mapped = [];
  for (const c of state.sbomParsed.components) {
    if (c.purl && !c.purl.startsWith("pkg:generic/")) {
      queries.push({ package: { purl: c.purl } });
      mapped.push(c);
    } else if (c.name && c.version) {
      queries.push({ version: c.version, package: { name: c.name } });
      mapped.push(c);
    }
  }

  if (!queries.length) {
    statusEl.textContent = "No queryable component versions found in this SBOM.";
    return;
  }

  btn.disabled = true;
  btn.textContent = "Querying OSV.dev...";
  statusEl.textContent = `Querying api.osv.dev for ${queries.length} components...`;

  try {
    const resp = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ queries })
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();

    const liveHits = [];
    (data.results || []).forEach((res, idx) => {
      const comp = mapped[idx];
      (res.vulns || []).slice(0, 3).forEach((v) => {
        liveHits.push({
          id: v.id,
          component: comp.name,
          version: comp.version,
          severity: "Live OSV Match",
          summary: v.summary || `OSV advisory ${v.id} affecting ${comp.name}@${comp.version}. Open OSV.dev link for complete details.`,
          url: `https://osv.dev/vulnerability/${encodeURIComponent(v.id)}`
        });
      });
    });

    if (liveHits.length) {
      state.advisories = liveHits;
      statusEl.textContent = `Live OSV.dev scan complete: ${liveHits.length} advisories returned.`;
    } else if (state.advisories.length) {
      statusEl.textContent = `Queried ${queries.length} packages via OSV.dev (generic C/C++ firmware PURLs track under NVD/CPE; retaining ${state.advisories.length} baseline advisories).`;
    } else {
      statusEl.textContent = `Live OSV.dev scan complete: 0 advisories returned for ${queries.length} components.`;
    }
    renderAdvisories();
  } catch (err) {
    statusEl.textContent = `Could not reach OSV.dev (${err.message}). Displaying local baseline advisories.`;
  } finally {
    btn.disabled = false;
    btn.textContent = "Check Live CVEs (OSV.dev)";
  }
}

function setAwareNow() {
  const now = new Date();
  const isoLocal = new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  document.getElementById("fAwareAt").value = isoLocal;
}

function getArticle14Payload() {
  const awareInput = document.getElementById("fAwareAt").value;
  const awareDate = awareInput ? new Date(awareInput) : new Date();
  const dl24 = new Date(awareDate.getTime() + 24 * 3600 * 1000);
  const dl72 = new Date(awareDate.getTime() + 72 * 3600 * 1000);
  const dl14 = new Date(awareDate.getTime() + 14 * 24 * 3600 * 1000);

  document.getElementById("dl24h").textContent = formatUtc(dl24);
  document.getElementById("dl72h").textContent = formatUtc(dl72);
  document.getElementById("dl14d").textContent = formatUtc(dl14);

  const states = Array.from(document.querySelectorAll("#memberStates input:checked")).map((i) => i.value);

  return {
    schema: "eu-cra-article-14-enisa-srp/v1",
    regulation: "Regulation (EU) 2024/2847",
    notification_stage: document.getElementById("fStage").value,
    generated_at_utc: new Date().toISOString(),
    manufacturer: {
      legal_name: document.getElementById("fManufacturer").value.trim(),
      coordinator_csirt: document.getElementById("fCsirt").value
    },
    product_with_digital_elements: {
      name: document.getElementById("fProduct").value.trim(),
      affected_versions: document.getElementById("fVersions").value.trim(),
      member_states_made_available: states
    },
    vulnerability_or_incident: {
      identifier: document.getElementById("fCve").value.trim(),
      exploitation_status: document.getElementById("fExploited").value,
      manufacturer_awareness_utc: awareDate.toISOString(),
      statutory_deadlines_utc: {
        early_warning_24h: dl24.toISOString(),
        vulnerability_notification_72h: dl72.toISOString(),
        final_report_14d: dl14.toISOString()
      },
      technical_summary: document.getElementById("fSummary").value.trim(),
      corrective_and_mitigating_measures: document.getElementById("fMitigation").value.trim()
    },
    linked_sbom_sha256: state.sbomHash || null
  };
}

async function updateArticle14Preview() {
  const payload = getArticle14Payload();
  const str = JSON.stringify(payload, null, 2);
  document.getElementById("art14Preview").textContent = str;
  const hash = await sha256Hex(str);
  document.getElementById("art14Hash").textContent = hash;
}

function updateClassifier() {
  const cat = document.getElementById("cCategory").value;
  const harm = document.getElementById("cHarmonized").value === "yes";
  const years = Math.max(1, Number(document.getElementById("cSupportYears").value) || 5);
  const budget = Math.max(0, Number(document.getElementById("cBudget").value) || 0);

  const badge = document.getElementById("classBadge");
  const outRoute = document.getElementById("outRoute");
  const outNotified = document.getElementById("outNotified");
  const outSupport = document.getElementById("outSupport");

  if (cat === "default") {
    badge.textContent = "DEFAULT CATEGORY (~90% of Products with Digital Elements)";
    badge.style.background = "#e6f4ea";
    badge.style.color = "#137333";
    outRoute.textContent = "Module A (Internal Control / Self-Assessment) — Annex VII Technical File + EU Declaration of Conformity.";
    outNotified.textContent = "No — Self-assessment permitted directly by manufacturer.";
  } else if (cat.startsWith("class1")) {
    badge.textContent = "IMPORTANT PRODUCT — CLASS I (Annex III, Part I)";
    badge.style.background = "#fef7e0";
    badge.style.color = "#b06000";
    outRoute.textContent = harm
      ? "Module A (Self-Assessment) permitted ONLY when Harmonized European Standards (hEN) are fully applied."
      : "Third-Party Conformity Assessment required: EU-Type Examination (Module B+C) or Full Quality Assurance (Module H).";
    outNotified.textContent = harm ? "No (if full harmonized standards applied)" : "Yes — Notified Body required";
  } else if (cat.startsWith("class2")) {
    badge.textContent = "IMPORTANT PRODUCT — CLASS II (Annex III, Part II)";
    badge.style.background = "#fce8e6";
    badge.style.color = "#c5221f";
    outRoute.textContent = "Mandatory Third-Party Assessment: EU-Type Examination (Module B+C) or Full Quality Assurance (Module H).";
    outNotified.textContent = "Yes — Mandatory Notified Body involvement regardless of harmonized standards.";
  } else {
    badge.textContent = "CRITICAL PRODUCT (Annex IV)";
    badge.style.background = "#fce8e6";
    badge.style.color = "#c5221f";
    outRoute.textContent = "European Cybersecurity Certification Scheme (EUCC / CSA) at Assurance Level Substantial or High.";
    outNotified.textContent = "Yes — Accredited Certification Body required.";
  }

  outSupport.textContent =
    years < 5
      ? `${years} years selected — WARNING: CRA Article 13(8) mandates a minimum 5-year support period unless product lifetime is objectively shorter.`
      : `${years} years active vulnerability handling & security updates (meets CRA 5-year statutory floor).`;

  const grant = Math.min(30000, Math.round(budget * 0.5));
  const net = Math.max(0, budget - grant);
  document.getElementById("gTotal").textContent = `EUR ${budget.toLocaleString("en-US")}`;
  document.getElementById("gGrant").textContent = `EUR ${grant.toLocaleString("en-US")}`;
  document.getElementById("gNet").textContent = `EUR ${net.toLocaleString("en-US")}`;
}

function initAnnexForClient(clientKey) {
  const profile = CLIENT_PROFILES[clientKey];
  state.annexState = ANNEX_VII_SECTIONS.map((sec, idx) => ({
    ...sec,
    status: profile.annexStatuses[idx] || "missing",
    evidenceNote: clientKey === "alpen" ? sec.note : ""
  }));
  renderAnnexList();
}

async function renderAnnexList() {
  const container = document.getElementById("annexList");
  const readyCount = state.annexState.filter((s) => s.status === "ready").length;
  const pct = Math.round((readyCount / state.annexState.length) * 100);

  document.getElementById("annexProgressLabel").textContent = `${readyCount} of ${state.annexState.length} mandatory Annex VII sections Audit-Ready (${pct}%)`;
  document.getElementById("annexProgressFill").style.width = `${pct}%`;
  document.getElementById("kpiAnnexScore").textContent = `${readyCount} / ${state.annexState.length} Ready`;

  const manifestObj = {
    client: CLIENT_PROFILES[state.clientKey].name,
    product: CLIENT_PROFILES[state.clientKey].product,
    sbom_sha256: state.sbomHash || null,
    sections: state.annexState.map((s) => ({ id: s.id, status: s.status, evidenceNote: s.evidenceNote }))
  };
  const hash = await sha256Hex(JSON.stringify(manifestObj));
  document.getElementById("annexManifestHash").textContent = `SHA-256: ${hash.slice(0, 20)}...`;

  container.innerHTML = state.annexState
    .map((sec, idx) => {
      const badgeCls =
        sec.status === "ready" ? "pill-pass" : sec.status === "in_progress" ? "pill-warn" : "pill-fail";
      const badgeLbl =
        sec.status === "ready" ? "Audit-Ready" : sec.status === "in_progress" ? "In Progress" : "Missing";
      return `
        <div class="annex-item">
          <div class="annex-head">
            <div>
              <div class="annex-title">${escapeHtml(sec.title)}</div>
              <div class="annex-ref">${escapeHtml(sec.ref)} &middot; ${escapeHtml(sec.desc)}</div>
            </div>
            <span class="pill ${badgeCls}">${badgeLbl}</span>
          </div>
          <div class="annex-controls">
            <select data-annex-status="${idx}">
              <option value="missing" ${sec.status === "missing" ? "selected" : ""}>Missing</option>
              <option value="in_progress" ${sec.status === "in_progress" ? "selected" : ""}>In Progress</option>
              <option value="ready" ${sec.status === "ready" ? "selected" : ""}>Audit-Ready</option>
            </select>
            <input type="text" data-annex-note="${idx}" value="${escapeHtml(sec.evidenceNote)}" placeholder="Document link, ticket ref, or compliance note..." />
          </div>
        </div>
      `;
    })
    .join("");

  container.querySelectorAll("[data-annex-status]").forEach((sel) => {
    sel.addEventListener("change", () => {
      state.annexState[Number(sel.dataset.annexStatus)].status = sel.value;
      renderAnnexList();
    });
  });

  container.querySelectorAll("[data-annex-note]").forEach((inp) => {
    inp.addEventListener("input", () => {
      state.annexState[Number(inp.dataset.annexNote)].evidenceNote = inp.value;
    });
  });
}

function applyClientProfile(clientKey) {
  state.clientKey = clientKey;
  const p = CLIENT_PROFILES[clientKey];
  document.getElementById("fManufacturer").value = p.name;
  document.getElementById("fProduct").value = p.product;
  document.getElementById("fVersions").value = p.versions;
  document.getElementById("fCsirt").value = p.csirt;
  document.getElementById("cCategory").value = p.category;
  document.getElementById("cSupportYears").value = p.supportYears;
  document.getElementById("cBudget").value = p.budget;

  updateArticle14Preview();
  updateClassifier();
  initAnnexForClient(clientKey);
}

function buildInquiryMailto() {
  const plan = document.getElementById("mPlan")?.value || "14-Day Guided Pilot (EUR 0)";
  const orgType = document.getElementById("mOrgType").value;
  const company = document.getElementById("mCompany").value.trim() || "(Your Company)";
  const scope = document.getElementById("mScope").value;
  const pipeline = document.getElementById("mPipeline").value;
  const notes = document.getElementById("mNotes").value.trim() || "Interested in a 14-day tailored pilot / walkthrough.";

  const subject = `CRA Desk Inquiry (${plan.split(" (")[0]}) - ${company}`;
  const body =
    `Hi CRA Desk team,\n\n` +
    `We would like to discuss onboarding / a 14-day pilot for EU Cyber Resilience Act compliance.\n\n` +
    `Selected Plan: ${plan}\n` +
    `Organization Type: ${orgType}\n` +
    `Company & Country: ${company}\n` +
    `Scope: ${scope}\n` +
    `Integration Focus: ${pipeline}\n` +
    `Notes: ${notes}\n`;

  return {
    subject,
    body,
    href: `mailto:contact@cra-desk.dev?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`
  };
}

document.addEventListener("DOMContentLoaded", () => {
  updateCeCountdown();
  setAwareNow();

  // Tabs & Top-nav Jump Links
  document.querySelectorAll(".tab-pill").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-jump-tab]").forEach((link) => {
    link.addEventListener("click", () => switchTab(link.dataset.jumpTab));
  });

  // Client Switcher
  document.getElementById("clientSelect").addEventListener("change", (e) => {
    applyClientProfile(e.target.value);
  });

  // SBOM Upload & Drag-Drop
  const dropZone = document.getElementById("dropZone");
  const fileInput = document.getElementById("sbomFileInput");
  dropZone.addEventListener("click", () => fileInput.click());
  dropZone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") fileInput.click();
  });
  dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("drag-over"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("drag-over");
    const file = e.dataTransfer.files[0];
    if (file) handleSbomFile(file);
  });
  fileInput.addEventListener("change", (e) => {
    const file = e.target.files[0];
    if (file) handleSbomFile(file);
  });

  function handleSbomFile(file) {
    const reader = new FileReader();
    reader.onload = async () => {
      try {
        const json = JSON.parse(String(reader.result));
        await loadSbomObject(json, false);
      } catch (err) {
        alert("Could not parse SBOM JSON: " + err.message);
      }
    };
    reader.readAsText(file);
  }

  document.getElementById("btnLoadSample").addEventListener("click", () => {
    loadSbomObject(SAMPLE_CYCLONEDX, true);
  });

  document.getElementById("btnCheckOsv").addEventListener("click", checkLiveOsv);

  // CSAF 2.0 VEX JSON Export
  document.getElementById("btnExportCsaf").addEventListener("click", () => {
    if (!state.sbomParsed) return;
    const profile = CLIENT_PROFILES[state.clientKey];
    const nowIso = new Date().toISOString();
    const csafDoc = {
      document: {
        category: "csaf_vex",
        csaf_version: "2.0",
        title: `${profile.name} — EU CRA Vulnerability Exploitability eXchange (VEX)`,
        publisher: {
          category: "vendor",
          name: profile.name,
          namespace: "https://xity4uu-a11y.github.io/cra-desk/"
        },
        tracking: {
          id: `CRA-VEX-${Date.now()}`,
          status: "draft",
          version: "1",
          initial_release_date: nowIso,
          current_release_date: nowIso,
          generator: {
            engine: { name: "CRA Desk Compliance Engine", version: "1.0.0" },
            date: nowIso
          }
        },
        notes: [
          {
            category: "general",
            title: "Linked SBOM Integrity",
            text: `Source ${state.sbomParsed.format} SBOM SHA-256: ${state.sbomHash}`
          }
        ]
      },
      product_tree: {
        branches: [
          {
            category: "vendor",
            name: profile.name,
            branches: state.sbomParsed.components.map((c, idx) => ({
              category: "product_version",
              name: `${c.name}@${c.version || "unknown"}`,
              product: {
                product_id: `PID-${idx + 1}`,
                name: `${c.name} ${c.version || ""}`.trim(),
                product_identification_helper: c.purl ? { purl: c.purl } : undefined
              }
            }))
          }
        ]
      },
      vulnerabilities: state.advisories.map((adv) => {
        const matchIdx = state.sbomParsed.components.findIndex(
          (c) => c.name.toLowerCase() === adv.component.toLowerCase() && c.version === adv.version
        );
        const pid = matchIdx >= 0 ? `PID-${matchIdx + 1}` : "PID-1";
        return {
          cve: adv.id.startsWith("CVE-") ? adv.id : undefined,
          ids: [{ system_name: "OSV", text: adv.id }],
          title: `${adv.id} in ${adv.component}@${adv.version}`,
          notes: [{ category: "summary", text: adv.summary }],
          product_status: { under_investigation: [pid] },
          threats: [{ category: "impact", details: `CRA Article 14 triage pending (Severity: ${adv.severity || "TBD"})` }]
        };
      })
    };
    downloadJson(`cra-csaf-2.0-vex-${Date.now()}.json`, csafDoc);
  });

  document.getElementById("btnExportSbomAudit").addEventListener("click", () => {
    if (!state.sbomParsed) return;
    downloadJson(`cra-sbom-audit-${Date.now()}.json`, {
      exported_at_utc: new Date().toISOString(),
      client: CLIENT_PROFILES[state.clientKey].name,
      sbom_format: state.sbomParsed.format,
      sbom_sha256: state.sbomHash,
      component_count: state.sbomParsed.components.length,
      advisories: state.advisories,
      components: state.sbomParsed.components
    });
  });

  document.getElementById("componentFilter").addEventListener("input", (e) => {
    renderComponentsTable(e.target.value);
  });

  // Article 14 Form
  document.getElementById("art14Form").addEventListener("input", updateArticle14Preview);
  document.getElementById("art14Form").addEventListener("change", updateArticle14Preview);

  document.getElementById("btnPrefillExploit").addEventListener("click", () => {
    setAwareNow();
    document.getElementById("fStage").value = "EARLY_WARNING_24H";
    document.getElementById("fCve").value = "CVE-2023-48795 (Dropbear SSH 2022.83)";
    document.getElementById("fExploited").value = "YES_CONFIRMED";
    document.getElementById("fSummary").value =
      "Active scanning and exploitation attempts targeting exposed SSH management port (Dropbear 2022.83) across industrial gateway installations in DE/AT/NL.";
    document.getElementById("fMitigation").value =
      "Immediate advisory issued to restrict WAN SSH access; signed Dropbear 2024.84 patch verified and queued for staged OTA rollout.";
    updateArticle14Preview();
  });

  document.getElementById("btnCopyArt14").addEventListener("click", async () => {
    await navigator.clipboard.writeText(document.getElementById("art14Preview").textContent);
    const btn = document.getElementById("btnCopyArt14");
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = "Copy JSON"), 1400);
  });

  document.getElementById("btnDownloadArt14").addEventListener("click", async () => {
    const payload = getArticle14Payload();
    payload.integrity_sha256 = await sha256Hex(JSON.stringify(payload, null, 2));
    downloadJson(`enisa-srp-article14-${Date.now()}.json`, payload);
  });

  document.getElementById("btnPrintArt14").addEventListener("click", () => window.print());

  // Classifier
  ["cCategory", "cHarmonized", "cSupportYears", "cBudget"].forEach((id) => {
    document.getElementById(id).addEventListener("input", updateClassifier);
    document.getElementById(id).addEventListener("change", updateClassifier);
  });

  // Annex VII
  document.getElementById("btnExportAnnex7").addEventListener("click", async () => {
    const dossier = {
      schema: "eu-cra-annex-vii-technical-file/v1",
      regulation: "Regulation (EU) 2024/2847",
      retention_horizon_years: 10,
      exported_at_utc: new Date().toISOString(),
      client: CLIENT_PROFILES[state.clientKey].name,
      product: CLIENT_PROFILES[state.clientKey].product,
      linked_sbom_sha256: state.sbomHash || null,
      sections: state.annexState
    };
    dossier.manifest_sha256 = await sha256Hex(JSON.stringify(dossier, null, 2));
    downloadJson(`annex-vii-technical-file-${Date.now()}.json`, dossier);
  });

  document.getElementById("btnPrintAnnex7").addEventListener("click", () => window.print());

  // White-Label Agency Preview
  const wlToggle = document.getElementById("btnWhiteLabelToggle");
  const wlBar = document.getElementById("wlBar");
  const wlInput = document.getElementById("wlAgencyInput");
  const wlColor = document.getElementById("wlColorInput");
  const wlReset = document.getElementById("wlResetBtn");

  wlToggle.addEventListener("click", () => {
    wlBar.classList.toggle("hidden");
    if (!wlBar.classList.contains("hidden")) wlInput.focus();
  });

  wlInput.addEventListener("input", () => {
    const val = wlInput.value.trim();
    document.getElementById("brandNameText").textContent = val || "CRA Desk";
    document.getElementById("brandBadgeText").textContent = val ? "Partner Portal" : "EU 2024/2847";
    if (val) {
      const initials = val.split(/\s+/).slice(0, 2).map((w) => w[0]?.toUpperCase() || "").join("");
      document.getElementById("brandMark").textContent = initials || "CR";
    } else {
      document.getElementById("brandMark").innerHTML = DEFAULT_BRAND_SVG;
    }
  });

  wlColor.addEventListener("input", () => {
    document.documentElement.style.setProperty("--accent", wlColor.value);
    document.documentElement.style.setProperty("--accent-hover", wlColor.value);
  });

  wlReset.addEventListener("click", () => {
    wlInput.value = "";
    wlColor.value = "#1a73e8";
    document.getElementById("brandNameText").textContent = "CRA Desk";
    document.getElementById("brandBadgeText").textContent = "EU 2024/2847";
    document.getElementById("brandMark").innerHTML = DEFAULT_BRAND_SVG;
    document.documentElement.style.setProperty("--accent", "#1a73e8");
    document.documentElement.style.setProperty("--accent-hover", "#1557b0");
  });

  // Onboarding Modal & Pricing Plan Wiring
  const modal = document.getElementById("pilotModal");
  const openModal = (selectedPlan) => {
    if (selectedPlan && document.getElementById("mPlan")) {
      document.getElementById("mPlan").value = selectedPlan;
    }
    modal.classList.remove("hidden");
    updateInquiryHref();
  };
  const closeModal = () => modal.classList.add("hidden");

  ["btnOpenModalNav", "btnOpenModalHero", "btnOpenModalFooter"].forEach((id) => {
    document.getElementById(id).addEventListener("click", () => openModal());
  });
  document.querySelectorAll("[data-select-plan]").forEach((btn) => {
    btn.addEventListener("click", () => openModal(btn.dataset.selectPlan));
  });
  document.getElementById("btnCloseModal").addEventListener("click", closeModal);
  modal.addEventListener("click", (e) => {
    if (e.target === modal) closeModal();
  });

  function updateInquiryHref() {
    const { href } = buildInquiryMailto();
    document.getElementById("btnSendInquiry").setAttribute("href", href);
  }

  ["mPlan", "mOrgType", "mCompany", "mScope", "mPipeline", "mNotes"].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.addEventListener("input", updateInquiryHref);
    el.addEventListener("change", updateInquiryHref);
  });

  document.getElementById("btnCopyInquiry").addEventListener("click", async () => {
    const { subject, body } = buildInquiryMailto();
    await navigator.clipboard.writeText(`To: contact@cra-desk.dev\nSubject: ${subject}\n\n${body}`);
    const b = document.getElementById("btnCopyInquiry");
    b.textContent = "Copied to Clipboard";
    setTimeout(() => (b.textContent = "Copy Brief to Clipboard"), 1600);
  });

  document.getElementById("btnCopyPilotEmail").addEventListener("click", async () => {
    await navigator.clipboard.writeText("contact@cra-desk.dev");
    const b = document.getElementById("btnCopyPilotEmail");
    b.textContent = "Copied: contact@cra-desk.dev";
    setTimeout(() => (b.textContent = "Copy Email: contact@cra-desk.dev"), 1800);
  });

  // Init live sample workspace
  applyClientProfile("alpen");
  loadSbomObject(SAMPLE_CYCLONEDX, true);
});
