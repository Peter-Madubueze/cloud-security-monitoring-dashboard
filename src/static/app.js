const severityFilter = document.getElementById("filter-severity");
const checkFilter = document.getElementById("filter-check");
const searchFilter = document.getElementById("filter-search");
const refreshBtn = document.getElementById("refresh-btn");

function rows() {
  return Array.from(document.querySelectorAll(".finding-row"));
}

function populateCheckFilter() {
  const checks = [...new Set(rows().map((row) => row.dataset.check))].sort();
  for (const check of checks) {
    const option = document.createElement("option");
    option.value = check;
    option.textContent = check;
    checkFilter.appendChild(option);
  }
}

function applyFilters() {
  const severity = severityFilter.value;
  const check = checkFilter.value;
  const query = searchFilter.value.trim().toLowerCase();

  for (const row of rows()) {
    const matchesSeverity = !severity || row.dataset.severity === severity;
    const matchesCheck = !check || row.dataset.check === check;
    const matchesQuery = !query || row.dataset.search.toLowerCase().includes(query);
    row.classList.toggle("hidden", !(matchesSeverity && matchesCheck && matchesQuery));
  }
}

function setText(id, value) {
  const node = document.getElementById(id);
  if (node) node.textContent = value;
}

function renderReport(report) {
  setText("meta-account", report.account_id);
  setText("meta-region", report.region);
  setText("meta-generated", report.generated_at);
  setText(
    "meta-resources",
    `${report.resources_scanned.s3_buckets} buckets · ${report.resources_scanned.security_groups} security groups`
  );
  setText("count-critical", report.summary.by_severity.CRITICAL);
  setText("count-high", report.summary.by_severity.HIGH);
  setText("count-medium", report.summary.by_severity.MEDIUM);
  setText("count-low", report.summary.by_severity.LOW);
  setText("count-info", report.summary.by_severity.INFO);
  setText("count-total", report.summary.total);
}

async function refreshScan() {
  refreshBtn.disabled = true;
  refreshBtn.textContent = "Scanning…";
  try {
    const response = await fetch("/api/scan", { method: "POST" });
    const report = await response.json();
    renderReport(report);
    window.location.reload();
  } finally {
    refreshBtn.disabled = false;
    refreshBtn.textContent = "Re-run scan";
  }
}

populateCheckFilter();
severityFilter.addEventListener("change", applyFilters);
checkFilter.addEventListener("change", applyFilters);
searchFilter.addEventListener("input", applyFilters);
refreshBtn.addEventListener("click", refreshScan);
