const BASE_URL = "http://127.0.0.1:5000";

// Total vulnerabilities
fetch(`${BASE_URL}/api/stats/total`)
  .then(res => res.json())
  .then(data => {
    document.getElementById("total").innerText = data.total_vulnerabilities;
  });

// Risk chart
fetch(`${BASE_URL}/api/stats/risks`)
  .then(res => res.json())
  .then(data => {
    const ctx = document.getElementById("riskChart").getContext("2d");

    new Chart(ctx, {
      type: "pie",
      data: {
        labels: Object.keys(data),
        datasets: [{
          data: Object.values(data),
        }]
      }
    });
  });

// Latest alerts
fetch(`${BASE_URL}/api/stats/latest-alerts`)
  .then(res => res.json())
  .then(data => {
    const alertList = document.getElementById("alerts");
    data.forEach(alert => {
      const li = document.createElement("li");
      li.innerText = `${alert.cve_id} - ${alert.risk}`;
      alertList.appendChild(li);
    });
  });


  const tableBody = document.getElementById("vulnTable");
const filter = document.getElementById("productFilter");

function loadVulnerabilities(product = "") {
  let url = "http://127.0.0.1:5000/api/vulnerabilities";
  if (product) url += "?product=" + product;

  fetch(url)
    .then(res => res.json())
    .then(res => {
      tableBody.innerHTML = "";
      res.data.forEach(v => {
        const row = `
          <tr>
            <td>${v.cve_id}</td>
            <td>${v.risk_level}</td>
            <td>${v.cvss_score}</td>
            <td>${v.published}</td>
          </tr>`;
        tableBody.innerHTML += row;
      });
    });
}

filter.addEventListener("change", () => {
  loadVulnerabilities(filter.value);
});

loadVulnerabilities();
