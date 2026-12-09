function agentEscape(value) {
  return String(value ?? "").replace(/[&<>"']/g, ch => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  }[ch]));
}

function showAgentError(message) {
  const box = document.getElementById("agent-page-error");
  box.textContent = message;
  box.classList.remove("d-none");
}

async function loadAgents() {
  const box = document.getElementById("agent-list");
  try {
    const data = await nsFetch("/api/agents");
    const agents = Array.isArray(data.agents) ? data.agents : [];
    if (!agents.length) {
      box.innerHTML = '<div class="text-secondary">No devices paired yet.</div>';
      return;
    }
    box.innerHTML = `
      <table class="table table-dark align-middle">
        <thead><tr><th>Device</th><th>Last seen</th><th>Status</th><th></th></tr></thead>
        <tbody>
          ${agents.map(agent => `
            <tr>
              <td>${agentEscape(agent.name)}</td>
              <td>${agent.last_seen_at ? agentEscape(new Date(agent.last_seen_at).toLocaleString()) : "Never connected"}</td>
              <td>${agent.revoked ? '<span class="badge text-bg-secondary">Revoked</span>' : '<span class="badge text-bg-success">Active</span>'}</td>
              <td class="text-end">${agent.revoked ? "" : `<button class="btn btn-sm btn-outline-danger" data-revoke-agent="${Number(agent.id)}">Revoke</button>`}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>`;
  } catch (error) {
    showAgentError(error.message || "Could not load paired devices.");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  let currentCode = "";
  const generate = document.getElementById("btn-create-pairing");
  generate.addEventListener("click", async () => {
    generate.disabled = true;
    try {
      const data = await nsFetch("/api/agents/pairing", { method: "POST", body: "{}" });
      currentCode = data.pairing_code;
      document.getElementById("pairing-code").textContent = currentCode;
      document.getElementById("pairing-result").classList.remove("d-none");
      document.getElementById("agent-page-error").classList.add("d-none");
    } catch (error) {
      showAgentError(error.message || "Could not create pairing code.");
    } finally {
      generate.disabled = false;
    }
  });

  document.getElementById("btn-copy-pairing").addEventListener("click", async () => {
    if (!currentCode) return;
    try {
      await navigator.clipboard.writeText(currentCode);
    } catch (_) {
      showAgentError("Clipboard access was blocked. Select and copy the code manually.");
    }
  });

  document.getElementById("agent-list").addEventListener("click", async event => {
    const button = event.target.closest("[data-revoke-agent]");
    if (!button) return;
    const agentId = Number(button.dataset.revokeAgent);
    if (!Number.isInteger(agentId) || !confirm("Revoke this device's access?")) return;
    button.disabled = true;
    try {
      await nsFetch(`/api/agents/${agentId}/revoke`, { method: "POST", body: "{}" });
      await loadAgents();
    } catch (error) {
      showAgentError(error.message || "Could not revoke device.");
      button.disabled = false;
    }
  });

  loadAgents();
});
