const BASE_URL = "http://127.0.0.1:5000";

const tableBody = document.getElementById("vulnTable");
const filter = document.getElementById("productFilter");
const searchInput = document.getElementById("searchInput");

let riskChart;
let riskChartStats;

let highRiskTrendChart;
let totalCveTrendChart;
let alertsTrendChart;

/* ===================== SIDEBAR NAV ===================== */
document.querySelectorAll(".menu li").forEach(item => {
  item.addEventListener("click", () => {
    document.querySelectorAll(".menu li").forEach(i => i.classList.remove("active"));
    item.classList.add("active");

    document.querySelectorAll(".section").forEach(sec => sec.classList.remove("active"));
    document.getElementById(item.dataset.target).classList.add("active");

    // Load trends ONLY when stats is opened
    if (item.dataset.target === "statistics") {
      loadTrendCharts();
    }
  });
});

/* ===================== TOTAL CVEs ===================== */
fetch(`${BASE_URL}/api/stats/total`)
  .then(res => res.json())
  .then(d => {
    document.getElementById("total").innerText =
      d.total || d.total_vulnerabilities || 0;
  });

/* ===================== RISK STATS + PIE CHART ===================== */
fetch(`${BASE_URL}/api/stats/risks`)
  .then(res => res.json())
  .then(data => {
    const high = data.HIGH || 0;
    const medium = data.MEDIUM || 0;
    const low = data.LOW || 0;

    document.getElementById("highCount").innerText = high;
    document.getElementById("mediumCount").innerText = medium;
    document.getElementById("lowCount").innerText = low;

    if (riskChart) riskChart.destroy();
    if (riskChartStats) riskChartStats.destroy();

    const chartConfig = {
      type: "pie",
      data: {
        labels: ["HIGH", "MEDIUM", "LOW"],
        datasets: [{
          data: [high, medium, low],
          backgroundColor: ["#ff1744", "#ff9800", "#00e676"],
          borderWidth: 2
        }]
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            position: "top",
            labels: { color: "#e0e0e0" }
          }
        }
      }
    };

    riskChart = new Chart(document.getElementById("riskChart"), chartConfig);
    riskChartStats = new Chart(document.getElementById("riskChartStats"), chartConfig);
  });

/* ===================== ALERTS ===================== */
fetch(`${BASE_URL}/api/alerts`)
  .then(res => res.json())
  .then(data => {
    const ul = document.getElementById("alerts");
    ul.innerHTML = "";
    data.forEach(a => {
      const li = document.createElement("li");
      li.innerText = `${a.cve_id} - ${a.risk_level || a.risk}`;
      ul.appendChild(li);
    });
  });

/* ===================== VULNERABILITIES TABLE ===================== */
function loadVulnerabilities(product = "") {
  let url = `${BASE_URL}/api/vulnerabilities?timeline=normalized&limit=1000`;

  if (product) url += `&product=${product}`;

  fetch(url)
    .then(res => res.json())
    .then(res => {
      tableBody.innerHTML = "";

      res.data.forEach(v => {
        tableBody.innerHTML += `
          <tr>
            <td>${v.cve_id}</td>
            <td class="${v.risk_level.toLowerCase()}">${v.risk_level}</td>
            <td>${v.cvss_score}</td>
            <td>${v.published_normalized}</td>
          </tr>
        `;
      });
    });
}

/* ===================== FILTER ===================== */
filter.addEventListener("change", () => {
  loadVulnerabilities(filter.value);
});

/* ===================== SEARCH ===================== */
searchInput.addEventListener("keyup", e => {
  const q = e.target.value.toLowerCase();
  document.querySelectorAll("#vulnTable tr").forEach(row => {
    row.style.display = row.innerText.toLowerCase().includes(q) ? "" : "none";
  });
});

/* ===================== TREND-BASED STATISTICS ===================== */
function loadTrendCharts() {

  /* HIGH RISK TREND */
  fetch(`${BASE_URL}/api/stats/trends/high-risk`)
    .then(res => res.json())
    .then(data => {
      const ctx = document.getElementById("highRiskTrend");
      if (!ctx || data.dates.length === 0) return;

      if (highRiskTrendChart) highRiskTrendChart.destroy();

      highRiskTrendChart = new Chart(ctx, {
        type: "line",
        data: {
          labels: data.dates,
          datasets: [{
            label: "High Risk CVEs",
            data: data.counts,
            tension: 0.4,
            borderWidth: 2
          }]
        }
      });
    });

  /* TOTAL CVE TREND */
  fetch(`${BASE_URL}/api/stats/trends/total-cves`)
    .then(res => res.json())
    .then(data => {
      const ctx = document.getElementById("totalCveTrend");
      if (!ctx || data.months.length === 0) return;

      if (totalCveTrendChart) totalCveTrendChart.destroy();

      totalCveTrendChart = new Chart(ctx, {
        type: "bar",
        data: {
          labels: data.months,
          datasets: [{
            label: "Total CVEs",
            data: data.counts,
            borderWidth: 1
          }]
        }
      });
    });

  /* ALERTS TREND */
  fetch(`${BASE_URL}/api/stats/trends/alerts`)
    .then(res => res.json())
    .then(data => {
      const ctx = document.getElementById("alertsTrend");
      if (!ctx || data.dates.length === 0) return;

      if (alertsTrendChart) alertsTrendChart.destroy();

      alertsTrendChart = new Chart(ctx, {
        type: "line",
        data: {
          labels: data.dates,
          datasets: [{
            label: "High-Risk Alerts",
            data: data.counts,
            tension: 0.4,
            borderWidth: 2
          }]
        }
      });
    });
}

/* ===================== INITIAL LOAD ===================== */
loadVulnerabilities();
document.getElementById("dashboard").classList.add("active");
