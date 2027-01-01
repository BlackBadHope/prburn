/**
 * PRBurn — Client-Side Forensic Workbench Controller
 * Security invariant: ZERO innerHTML / outerHTML / insertAdjacentHTML / eval / inline handlers.
 * Every DOM node is built strictly through createElement + textContent + validated URLs.
 */

import {
  DEFAULT_COST_ASSUMPTIONS,
  computeBurnEstimate,
  fetchGitHubRepoForensics,
  isSafeGitHubUrl,
  parseDeepLinkRepo,
  parseOfflinePayload,
  validateRepoSlug,
} from './analyzer.js';
import {
  buildDeepLinkUrl,
  formatUsdFull,
  generateGitHubActionYaml,
  generateMarkdownReport,
  generatePreCommitScript,
  generateSvgBadge,
  sanitizeBadgeRepoSlug,
  sanitizeOrigin,
  sanitizeRepoLabel,
} from './guardrails.js';

const state = {
  benchmarkBundle: null,
  reports: [],
  selectedRepoKey: '',
  sortKey: 'slop',
  filterText: '',
  assumptions: { ...DEFAULT_COST_ASSUMPTIONS },
  activeStack: 'claude-code',
  activeTab: 'yaml',
  badgeBlobUrl: null,
  inMemoryPat: '',
  offlineFullPayload: null,
  scanAbort: null,
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function isSafeExternalUrl(url) {
  if (typeof url !== 'string') return false;
  return /^https:\/\/[^\s]+$/.test(url) || /^mailto:[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/.test(url);
}

function isSafeAnchorUrl(url) {
  return typeof url === 'string' && /^#[a-zA-Z0-9_-]+$/.test(url);
}

function gradePillClass(grade) {
  switch (grade) {
    case 'F':
      return 'pill pill-grade-f';
    case 'D':
      return 'pill pill-grade-d';
    case 'C':
      return 'pill pill-grade-c';
    case 'B':
      return 'pill pill-grade-b';
    case 'A':
      return 'pill pill-grade-a';
    default:
      return 'pill pill-neutral';
  }
}

function sourceLabel(mode) {
  if (mode === 'live_github') return 'Live GitHub Scan';
  if (mode === 'offline_json') return 'Offline Local JSON';
  return 'Live Benchmark';
}

function showStatus(nodeId, kind, text) {
  const box = document.getElementById(nodeId);
  if (!box) return;
  box.className = `status-banner status-${kind}`;
  box.textContent = text;
}

function hideStatus(nodeId) {
  const box = document.getElementById(nodeId);
  if (!box) return;
  box.className = 'status-banner is-hidden';
  box.textContent = '';
}

function getSelectedReport() {
  return state.reports.find((r) => r.repo === state.selectedRepoKey) || state.reports[0] || null;
}

function recomputeAllBurn() {
  for (const r of state.reports) {
    r.burn = computeBurnEstimate(r, state.assumptions);
  }
}

function renderFormulaSummary() {
  const ciPerPr = (
    state.assumptions.ciMinutesPerRun *
    state.assumptions.ciRunsPerPr *
    state.assumptions.ciCostPerMinUsd
  ).toFixed(2);
  const revPerPr = ((state.assumptions.reviewerMinutesPerPr / 60) * state.assumptions.reviewerHourlyUsd).toFixed(2);
  const elSummary = document.getElementById('formula-summary');
  if (elSummary) {
    elSummary.textContent = `Current unit costs: $${ciPerPr} CI/PR (${state.assumptions.ciRunsPerPr} runs × ${state.assumptions.ciMinutesPerRun}m) + $${revPerPr} review/PR (${state.assumptions.reviewerMinutesPerPr}m).`;
  }
  document.getElementById('val-ci-cost').textContent = `$${state.assumptions.ciCostPerMinUsd.toFixed(3)}/min`;
  document.getElementById('val-ci-min').textContent = `${state.assumptions.ciMinutesPerRun} min`;
  document.getElementById('val-rev-hr').textContent = `$${state.assumptions.reviewerHourlyUsd}/hr`;
}

function renderAggregateTelemetry() {
  const benchRepos = state.reports.filter((r) => r.source_mode === 'benchmark');
  const set = benchRepos.length > 0 ? benchRepos : state.reports;

  const scored = set.filter((r) => r.burn?.slop_index !== null && r.burn?.slop_index !== undefined);
  const totalFetched = set.reduce((acc, r) => acc + (r.sample?.total_prs_fetched || 0), 0);
  const totalNonMirror = set.reduce((acc, r) => acc + (r.sample?.non_mirror_prs ?? r.sample?.total_prs_fetched ?? 0), 0);
  const totalExcludedMirrors = set.reduce(
    (acc, r) => acc + (r.sample?.excluded_dep_mirror_prs ?? r.agent_footprint?.dep_or_mirror_bot_prs ?? 0),
    0
  );
  const totalAbandoned = set.reduce((acc, r) => acc + (r.sample?.closed_unmerged_in_sample || 0), 0);
  const totalThrash = set.reduce((acc, r) => acc + (r.forensics?.exact_hunk_overlap_pairs_48h || 0), 0);
  const totalBurn = set.reduce((acc, r) => acc + (r.burn?.total_monthly_burn_usd || 0), 0);
  const totalObserved = set.reduce((acc, r) => acc + (r.burn?.observed_sample_burn_usd || 0), 0);
  const cappedCount = set.filter((r) => r.burn?.window_capped).length;

  document.getElementById('agg-repos').textContent = `${scored.length} / ${set.length}`;
  document.getElementById('agg-prs').textContent = totalNonMirror.toLocaleString('en-US');
  document.getElementById('agg-prs-note').textContent =
    totalExcludedMirrors > 0
      ? `${totalExcludedMirrors.toLocaleString('en-US')} mirror/dep bots excl. (${totalFetched.toLocaleString('en-US')} fetched)`
      : `${totalFetched.toLocaleString('en-US')} decided PRs fetched`;
  document.getElementById('agg-abandoned').textContent = totalAbandoned.toLocaleString('en-US');
  document.getElementById('agg-thrash').textContent = totalThrash.toLocaleString('en-US');
  document.getElementById('agg-burn-label').textContent = `Bounded Monthly Burn Estimate (${scored.length} Scored ${scored.length === 1 ? 'Repo' : 'Repos'})`;
  document.getElementById('agg-burn').textContent = `${formatUsdFull(totalBurn)} / mo est.`;
  const rateBasis = `$${state.assumptions.ciCostPerMinUsd.toFixed(3)}/min · ${state.assumptions.ciMinutesPerRun}m CI · $${state.assumptions.reviewerHourlyUsd}/hr · ${state.assumptions.revertMultiplier}× rework`;
  const obsNote = cappedCount > 0
    ? `Estimate (n=${totalNonMirror.toLocaleString('en-US')} PRs · ${rateBasis}): observed ${formatUsdFull(totalObserved)} (${cappedCount} short-window ${cappedCount === 1 ? 'repo' : 'repos'} capped 4.3×)`
    : `Estimate (n=${totalNonMirror.toLocaleString('en-US')} PRs · ${rateBasis}): observed unscaled waste ${formatUsdFull(totalObserved)}`;
  document.getElementById('agg-observed-note').textContent = obsNote;
}

function sortedFilteredReports() {
  const needle = state.filterText.trim().toLowerCase();
  const filtered = needle
    ? state.reports.filter((r) => r.repo.toLowerCase().includes(needle))
    : [...state.reports];

  filtered.sort((a, b) => {
    switch (state.sortKey) {
      case 'burn':
        return (b.burn?.total_monthly_burn_usd || 0) - (a.burn?.total_monthly_burn_usd || 0);
      case 'agent':
        return (b.agent_footprint?.agent_share_pct || 0) - (a.agent_footprint?.agent_share_pct || 0);
      case 'zombie': {
        const za = a.forensics?.zombie_green_pct === null || a.forensics?.zombie_green_pct === undefined ? -1 : a.forensics.zombie_green_pct;
        const zb = b.forensics?.zombie_green_pct === null || b.forensics?.zombie_green_pct === undefined ? -1 : b.forensics.zombie_green_pct;
        return zb - za || (b.forensics?.zombie_green_sample_size || 0) - (a.forensics?.zombie_green_sample_size || 0);
      }
      case 'reverts':
        return (b.forensics?.explicit_reverts || 0) - (a.forensics?.explicit_reverts || 0);
      case 'slop':
      default: {
        const sa = a.burn?.slop_index === null || a.burn?.slop_index === undefined ? -1 : a.burn.slop_index;
        const sb = b.burn?.slop_index === null || b.burn?.slop_index === undefined ? -1 : b.burn.slop_index;
        return sb - sa || (b.burn?.total_monthly_burn_usd || 0) - (a.burn?.total_monthly_burn_usd || 0);
      }
    }
  });
  return filtered;
}

function renderLeaderboard() {
  const tbody = document.getElementById('leaderboard-body');
  clearNode(tbody);
  const rows = sortedFilteredReports();

  if (rows.length === 0) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', 'No repositories match that filter.');
    td.colSpan = 8;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }

  for (const r of rows) {
    const isSelected = r.repo === state.selectedRepoKey;
    const tr = el('tr', isSelected ? 'is-selected' : '');

    // Col 1: Repo + stars + mirror/window badges
    const tdRepo = el('td');
    const repoBtn = el('button', 'repo-cell-btn');
    repoBtn.type = 'button';
    repoBtn.setAttribute('aria-pressed', String(isSelected));
    repoBtn.appendChild(el('span', '', r.repo));
    const subParts = [];
    if (r.stars > 0) subParts.push(`${r.stars.toLocaleString('en-US')} stars`);
    if (r.sample?.mirror_heavy_sample) {
      subParts.push(`Mirror-heavy (${r.sample.excluded_dep_mirror_prs} excl.)`);
    } else if (r.source_mode !== 'benchmark') {
      subParts.push(sourceLabel(r.source_mode));
    } else {
      subParts.push(`${r.sample?.non_mirror_prs ?? r.sample?.total_prs_fetched ?? 0} PRs · ${r.sample?.raw_window_days ?? r.sample?.sample_window_days ?? 30}d`);
    }
    if (r.scan_completeness?.partial || r.scan_completeness?.incomplete) {
      subParts.push(`Partial scan (${r.scan_completeness.fetched_detail_prs}/${r.scan_completeness.requested_detail_prs})`);
    }
    repoBtn.appendChild(el('span', 'repo-stars', subParts.join(' · ')));
    tdRepo.appendChild(repoBtn);

    // Col 2: Slop Index
    const tdSlop = el('td', 'col-num');
    const hasSlop = r.burn?.slop_index !== null && r.burn?.slop_index !== undefined;
    const slopText = hasSlop
      ? `${r.burn.slop_index} · ${r.burn.grade}`
      : r.sample?.mirror_heavy_sample
        ? 'N/A · Mirrors'
        : 'N/A · Low N';
    const slopPill = el('span', gradePillClass(hasSlop ? r.burn?.grade : 'N/A'), slopText);
    tdSlop.appendChild(slopPill);

    // Col 3: AI / Bot %
    const tdAgent = el('td', 'col-num');
    if (r.sample?.mirror_heavy_sample) {
      tdAgent.appendChild(el('span', '', `${r.agent_footprint?.agent_share_pct ?? 0}%`));
      tdAgent.appendChild(el('span', 'cell-sub', `${r.sample.excluded_dep_mirror_prs} mirrors excl.`));
    } else {
      tdAgent.textContent = `${r.agent_footprint?.agent_share_pct ?? 0}% (${r.agent_footprint?.agent_or_bot_prs ?? 0})`;
    }

    // Col 4: Overall Abandoned Rate
    const abandonPct = Math.round((r.agent_footprint?.overall_abandon_rate || 0) * 100);
    const tdAbandon = el('td', 'col-num', hasSlop ? `${abandonPct}%` : 'N/A');

    // Col 5: Explicit Reverts
    const tdReverts = el('td', 'col-num', String(r.forensics?.explicit_reverts ?? 0));

    // Col 6: 48h Hunk Thrash
    const tdThrash = el('td', 'col-num', String(r.forensics?.exact_hunk_overlap_pairs_48h ?? 0));

    // Col 7: Zombie-Green %
    const zombieN = r.forensics?.zombie_green_sample_size || 0;
    const hasZombie = zombieN > 0 && r.forensics?.zombie_green_pct !== null && r.forensics?.zombie_green_pct !== undefined;
    const tdZombie = el('td', 'col-num');
    tdZombie.appendChild(el('span', '', hasZombie ? `${r.forensics.zombie_green_pct}%` : 'N/A (0)'));
    if (hasZombie && zombieN < 10) {
      tdZombie.appendChild(el('span', 'cell-sub', `n=${zombieN} · low-n`));
    }

    // Col 8: Bounded Monthly Burn Estimate (+ sample size & low-confidence warning)
    const tdBurn = el('td', 'col-num');
    const rowNonMirror = r.sample?.non_mirror_prs ?? r.sample?.total_prs_fetched ?? 0;
    tdBurn.appendChild(el('span', '', hasSlop ? `${formatUsdFull(r.burn?.total_monthly_burn_usd || 0)} est.` : 'N/A'));
    if (hasSlop) {
      const burnHints = [`n=${rowNonMirror}`];
      if (r.burn?.small_sample) burnHints.push('low-n warning');
      if (r.burn?.window_capped) burnHints.push(`capped 4.3× · ${r.sample?.raw_window_days}d`);
      tdBurn.appendChild(el('span', 'cell-sub', burnHints.join(' · ')));
    }

    tr.append(tdRepo, tdSlop, tdAgent, tdAbandon, tdReverts, tdThrash, tdZombie, tdBurn);

    const selectHandler = () => {
      state.selectedRepoKey = r.repo;
      renderLeaderboard();
      renderXrayDetail();
      syncRepoSelector();
      renderGuardrails();
    };
    tr.addEventListener('click', selectHandler);
    repoBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      selectHandler();
    });

    tbody.appendChild(tr);
  }
}

function renderEvidenceList(containerId, items, emptyMessage, renderItem) {
  const ul = document.getElementById(containerId);
  clearNode(ul);
  if (!Array.isArray(items) || items.length === 0) {
    ul.appendChild(el('li', 'evidence-empty', emptyMessage));
    return;
  }
  for (const item of items) {
    ul.appendChild(renderItem(item));
  }
}

function createSafePrLink(prNumber, url) {
  if (isSafeGitHubUrl(url)) {
    const a = el('a', 'evidence-link', `#${prNumber}`);
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
  }
  return el('span', 'mono-num', `#${prNumber}`);
}

function renderXrayDetail() {
  const r = getSelectedReport();
  if (!r) return;

  const sample = r.sample || {};
  const agent = r.agent_footprint || {};
  const forensics = r.forensics || {};
  const burn = r.burn || computeBurnEstimate(r, state.assumptions);

  document.getElementById('xray-repo-name').textContent = r.repo;

  const srcBadge = document.getElementById('xray-source-badge');
  srcBadge.textContent = sourceLabel(r.source_mode);
  srcBadge.className = r.source_mode === 'live_github' ? 'pill pill-info' : r.source_mode === 'offline_json' ? 'pill pill-clean' : 'pill pill-neutral';

  const hasSlop = burn.slop_index !== null && burn.slop_index !== undefined;
  const nonMirrorCount = sample.non_mirror_prs ?? sample.total_prs_fetched ?? 0;
  const excludedMirrors = sample.excluded_dep_mirror_prs ?? agent.dep_or_mirror_bot_prs ?? 0;
  const rawWindowDays = sample.raw_window_days ?? sample.sample_window_days ?? 30;

  const gradeBadge = document.getElementById('xray-grade-badge');
  gradeBadge.textContent = hasSlop ? `Grade ${burn.grade} · ${burn.verdict}` : `Grade N/A · ${burn.verdict}`;
  gradeBadge.className = gradePillClass(hasSlop ? burn.grade : 'N/A');

  const metaParts = [
    `${nonMirrorCount}/${sample.total_prs_fetched || 0} non-mirror PRs`,
    `${sample.detailed_prs_with_diffs || 0} diffs + reviews`,
    `${rawWindowDays}d created-at window`,
  ];
  if (excludedMirrors > 0) metaParts.push(`${excludedMirrors} dep/mirror bots excluded`);
  if (r.scan_completeness?.partial || r.scan_completeness?.incomplete) {
    metaParts.push(`PARTIAL SCAN (${r.scan_completeness.fetched_detail_prs}/${r.scan_completeness.requested_detail_prs} details)`);
  }
  if (r.stars > 0) metaParts.unshift(`${r.stars.toLocaleString('en-US')} stars`);
  document.getElementById('xray-meta-line').textContent = metaParts.join(' · ');

  const partialWarnEl = document.getElementById('xray-partial-warning');
  if (r.scan_completeness && (r.scan_completeness.partial || r.scan_completeness.incomplete)) {
    partialWarnEl.textContent =
      r.scan_completeness.warning ||
      `Partial scan (incomplete): fetched details for ${r.scan_completeness.fetched_detail_prs}/${r.scan_completeness.requested_detail_prs} PRs (${r.scan_completeness.failed_detail_prs} failed, ${r.scan_completeness.skipped_detail_prs} skipped).`;
    partialWarnEl.classList.remove('is-hidden');
  } else {
    partialWarnEl.textContent = '';
    partialWarnEl.classList.add('is-hidden');
  }

  const ghLink = document.getElementById('xray-github-link');
  if (isSafeGitHubUrl(r.html_url)) {
    ghLink.href = r.html_url;
    ghLink.classList.remove('is-hidden');
  } else {
    ghLink.classList.add('is-hidden');
  }

  const deepLinkBtn = document.getElementById('btn-copy-deeplink');
  const canDeepLink =
    r.source_mode !== 'offline_json' &&
    parseDeepLinkRepo(`?repo=${encodeURIComponent(String(r.repo || ''))}`) !== null;
  deepLinkBtn.classList.toggle('is-hidden', !canDeepLink);

  document.getElementById('xray-slop').textContent = hasSlop ? `${burn.slop_index} / 100` : 'N/A';
  document.getElementById('xray-verdict').textContent = burn.verdict;
  const burnBasisShort = `$${state.assumptions.ciCostPerMinUsd.toFixed(3)}/min · ${state.assumptions.ciMinutesPerRun}m × ${state.assumptions.ciRunsPerPr} CI · $${state.assumptions.reviewerHourlyUsd}/hr · ${state.assumptions.revertMultiplier}× rework`;
  document.getElementById('xray-burn-mo').textContent = hasSlop ? `${formatUsdFull(burn.total_monthly_burn_usd)}/mo est.` : 'N/A';
  document.getElementById('xray-burn-yr').textContent = hasSlop
    ? `Estimate (n=${nonMirrorCount} PRs · ${rawWindowDays}d): observed ${formatUsdFull(burn.observed_sample_burn_usd || 0)} · ${formatUsdFull(burn.annual_burn_usd)}/yr · ${burnBasisShort}`
    : 'Mirror-only / insufficient sample';

  document.getElementById('xray-agent-share').textContent = `${agent.agent_share_pct || 0}%`;
  document.getElementById('xray-agent-detail').textContent =
    `${agent.agent_or_bot_prs || 0} coding-agent (${excludedMirrors} dep/mirror bots excluded)`;

  const zombieSampleN = forensics.zombie_green_sample_size || 0;
  const hasZombie = zombieSampleN > 0 && forensics.zombie_green_pct !== null && forensics.zombie_green_pct !== undefined;
  document.getElementById('xray-zombie').textContent = hasZombie ? `${forensics.zombie_green_pct}%` : 'N/A';
  document.getElementById('xray-zombie-detail').textContent = hasZombie
    ? `${forensics.zombie_green_unreviewed_merged || 0}/${zombieSampleN} merged w/ 0 human approvals${zombieSampleN < 10 ? ' (low-n damped)' : ''}`
    : '0 non-mirror merged diffs with reviews';

  document.getElementById('xray-net-gross').textContent =
    `${forensics.net_effective_merged ?? 0} / ${forensics.gross_merged_detailed ?? 0}`;
  document.getElementById('xray-alpha').textContent =
    `endogenous alpha=${forensics.endogenous_churn_alpha ?? 0}`;

  // Formula meters
  const comps = burn.slop_components || { waste: 0, thrash: 0, reverts: 0, zombie: null };
  document.getElementById('comp-waste-val').textContent = `${comps.waste ?? 0} / 30`;
  document.getElementById('comp-waste-meter').value = comps.waste ?? 0;
  document.getElementById('comp-thrash-val').textContent = `${comps.thrash ?? 0} / 25`;
  document.getElementById('comp-thrash-meter').value = comps.thrash ?? 0;
  document.getElementById('comp-reverts-val').textContent = `${comps.reverts ?? 0} / 20`;
  document.getElementById('comp-reverts-meter').value = comps.reverts ?? 0;
  document.getElementById('comp-zombie-val').textContent =
    comps.zombie !== null && comps.zombie !== undefined
      ? `${comps.zombie} / 25${burn.zombie_low_sample ? ` (n=${zombieSampleN} damped)` : ''}`
      : 'N/A (renormalized)';
  document.getElementById('comp-zombie-meter').value = comps.zombie ?? 0;

  // Burn ledger
  const burnWarnEl = document.getElementById('xray-burn-warning');
  if (burn.extrapolation_warning) {
    burnWarnEl.textContent = burn.extrapolation_warning;
    burnWarnEl.classList.remove('is-hidden');
  } else {
    burnWarnEl.textContent = '';
    burnWarnEl.classList.add('is-hidden');
  }
  document.getElementById('burn-observed-ledger').textContent =
    `${formatUsdFull(burn.observed_sample_burn_usd || 0)} est. (n=${nonMirrorCount} PRs · ${burn.observed_rework_prs ?? 0} rework PRs)`;
  document.getElementById('burn-ci-abandoned').textContent = `${formatUsdFull(burn.wasted_abandoned_ci_usd_mo)} / mo`;
  document.getElementById('burn-rev-abandoned').textContent = `${formatUsdFull(burn.wasted_abandoned_review_usd_mo)} / mo`;
  document.getElementById('burn-rework-label').textContent = `Revert & Hunk-Thrash Rework (${state.assumptions.revertMultiplier}×)`;
  document.getElementById('burn-rework').textContent = `${formatUsdFull(burn.revert_thrash_cost_usd_mo)} / mo`;
  document.getElementById('burn-total-ledger').textContent = hasSlop ? `${formatUsdFull(burn.total_monthly_burn_usd)} / mo est.` : 'N/A';
  document.getElementById('burn-assumptions-ledger').textContent =
    `CI $${state.assumptions.ciCostPerMinUsd.toFixed(3)}/min × ${state.assumptions.ciMinutesPerRun}m × ${state.assumptions.ciRunsPerPr} · Rev $${state.assumptions.reviewerHourlyUsd}/hr (${state.assumptions.reviewerMinutesPerPr}m) · ${state.assumptions.revertMultiplier}× · n=${nonMirrorCount}`;
  document.getElementById('burn-velocity').textContent = burn.window_capped
    ? `${rawWindowDays}d window (<7d floor; capped ${burn.monthly_scale_factor}×)`
    : `${rawWindowDays}d window (${burn.monthly_scale_factor}× · ~${burn.monthly_prs_projected.toLocaleString('en-US')} PRs/mo)`;

  // Evidence 1: Explicit Reverts
  renderEvidenceList(
    'evidence-reverts',
    forensics.revert_prs || [],
    'No explicit revert PRs detected in this sample.',
    (rev) => {
      const li = el('li', 'evidence-item');
      li.appendChild(createSafePrLink(rev.number, rev.url));
      li.appendChild(document.createTextNode(` ${rev.title}`));
      li.appendChild(el('span', 'evidence-sub', `by ${rev.author}${rev.merged ? ' · merged' : ' · unmerged'}`));
      return li;
    }
  );

  // Evidence 2: 48h Hunk-Overlap Oscillations
  renderEvidenceList(
    'evidence-oscillations',
    r.top_hunk_oscillations || [],
    'No 48h exact hunk-overlap fix/revert loops detected in detailed diffs.',
    (pair) => {
      const li = el('li', 'evidence-item');
      li.appendChild(createSafePrLink(pair.pr_a, pair.url_a));
      li.appendChild(document.createTextNode(' → '));
      li.appendChild(createSafePrLink(pair.pr_b, pair.url_b));
      li.appendChild(document.createTextNode(` (+${pair.dt_hours}h)`));
      const file = pair.overlapping_files?.[0]?.file || 'overlapping diff hunk';
      li.appendChild(el('span', 'evidence-sub', `${file} · ${pair.author_b}`));
      return li;
    }
  );

  // Evidence 3: Thrashing Hotspot Files + Abandoned AI PRs
  const combinedHotspots = [];
  for (const h of (r.thrashing_file_hotspots || []).slice(0, 4)) {
    combinedHotspots.push({ kind: 'file', file: h.file, touches: h.touches });
  }
  for (const a of (r.abandoned_agent_prs || []).slice(0, 4)) {
    combinedHotspots.push({ kind: 'abandoned', pr: a });
  }
  renderEvidenceList(
    'evidence-hotspots',
    combinedHotspots,
    'No repeating hotspot files or abandoned AI PRs flagged in this sample.',
    (item) => {
      const li = el('li', 'evidence-item');
      if (item.kind === 'file') {
        li.appendChild(el('strong', 'mono-num', `${item.touches}× `));
        li.appendChild(el('span', 'mono-num', item.file));
        li.appendChild(el('span', 'evidence-sub', 'Repeated diff hotspot across sample'));
      } else {
        li.appendChild(createSafePrLink(item.pr.number, item.pr.url));
        li.appendChild(document.createTextNode(` ${item.pr.title}`));
        li.appendChild(el('span', 'evidence-sub', `Abandoned AI PR · ${item.pr.author} (${item.pr.signal})`));
      }
      return li;
    }
  );
}

function syncRepoSelector() {
  const select = document.getElementById('guardrail-repo-select');
  if (!select) return;
  clearNode(select);
  for (const r of state.reports) {
    const slopLbl = r.burn?.slop_index !== null && r.burn?.slop_index !== undefined ? `Slop ${r.burn.slop_index}` : 'N/A';
    const opt = el('option', '', `${r.repo} (${slopLbl})`);
    opt.value = r.repo;
    if (r.repo === state.selectedRepoKey) opt.selected = true;
    select.appendChild(opt);
  }
}

function renderGuardrails() {
  const report = getSelectedReport();
  if (!report) return;

  const safeRepo = sanitizeRepoLabel(report.repo);
  const yamlText = generateGitHubActionYaml(report, { stack: state.activeStack });
  const precommitText = generatePreCommitScript(report, { stack: state.activeStack });
  const svgText = generateSvgBadge(report);
  const origin = sanitizeOrigin(window.location.origin);
  const markdownText = generateMarkdownReport(report, { origin });

  document.getElementById('out-yaml').textContent = yamlText;
  document.getElementById('out-precommit').textContent = precommitText;
  document.getElementById('out-markdown').textContent = markdownText;

  const hasSlop = report.burn?.slop_index !== null && report.burn?.slop_index !== undefined;
  const badgeRepo = sanitizeBadgeRepoSlug(report.repo);
  const badgeSlopParam = hasSlop ? String(Math.min(100, Math.max(0, Math.round(Number(report.burn.slop_index))))) : 'na';
  const badgeBurnParam = hasSlop ? Math.max(0, Math.round(Number(report.burn?.total_monthly_burn_usd) || 0)) : 0;
  const badgeUrl = `${origin}/api/badge?repo=${encodeURIComponent(badgeRepo)}&slop=${badgeSlopParam}&burn=${badgeBurnParam}`;
  document.getElementById('out-badge-md').textContent = `![PRBurn ${safeRepo} (self-reported)](${badgeUrl})`;

  // Render SVG preview strictly via inert Blob URL inside <img> (zero innerHTML!)
  if (state.badgeBlobUrl) {
    URL.revokeObjectURL(state.badgeBlobUrl);
    state.badgeBlobUrl = null;
  }
  const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
  state.badgeBlobUrl = URL.createObjectURL(blob);
  const previewImg = document.getElementById('badge-preview-img');
  previewImg.src = state.badgeBlobUrl;
  previewImg.alt = `PRBurn badge for ${safeRepo}: Slop ${report.burn?.slop_index ?? 'N/A'}`;
}

function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyWithFeedback(buttonEl, text) {
  const original = buttonEl.textContent;
  try {
    await navigator.clipboard.writeText(text);
    buttonEl.textContent = 'Copied';
  } catch {
    buttonEl.textContent = 'Copy blocked — select text';
  }
  setTimeout(() => {
    buttonEl.textContent = original;
  }, 1600);
}

function upsertReport(report) {
  const idx = state.reports.findIndex((r) => r.repo.toLowerCase() === report.repo.toLowerCase());
  if (idx >= 0) {
    state.reports[idx] = report;
  } else {
    state.reports.unshift(report);
  }
  state.selectedRepoKey = report.repo;
  recomputeAllBurn();
  renderAggregateTelemetry();
  renderLeaderboard();
  renderXrayDetail();
  syncRepoSelector();
  renderGuardrails();
}

function renderPricing(offers) {
  const grid = document.getElementById('pricing-grid');
  const ossBar = document.getElementById('oss-links-bar');
  const foot = document.getElementById('pricing-footer-note');
  clearNode(grid);
  clearNode(ossBar);
  clearNode(foot);

  for (const oss of offers.oss_links || []) {
    if (!isSafeExternalUrl(oss.url)) continue;
    const link = el('a', 'btn btn-quiet', oss.label);
    link.href = oss.url;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    ossBar.appendChild(link);
  }

  for (const tier of offers.tiers || []) {
    const card = el('article', tier.featured ? 'offer-tier is-featured' : 'offer-tier');

    const head = el('div', 'offer-head');
    head.appendChild(el('span', tier.featured ? 'pill pill-alert' : 'pill pill-neutral', tier.badge || ''));
    head.appendChild(el('h3', 'offer-name', tier.name));

    const priceRow = el('div', 'offer-price-row');
    priceRow.appendChild(el('span', 'offer-price', tier.price_display));
    priceRow.appendChild(el('span', 'offer-period', tier.billing_period));
    head.appendChild(priceRow);

    const summary = el('p', 'offer-summary', tier.summary);

    const ul = el('ul', 'offer-features');
    for (const feat of tier.features || []) {
      ul.appendChild(el('li', '', feat));
    }

    const cta = el('a', tier.featured ? 'btn btn-primary offer-cta' : 'btn btn-dark offer-cta', tier.cta_label);
    if (tier.external && isSafeExternalUrl(tier.cta_url)) {
      cta.href = tier.cta_url;
      if (tier.cta_url.startsWith('https://')) {
        cta.target = '_blank';
        cta.rel = 'noopener noreferrer';
      }
    } else if (isSafeAnchorUrl(tier.cta_url)) {
      cta.href = tier.cta_url;
    } else {
      cta.href = '#scanner';
    }

    card.append(head, summary, ul, cta);
    grid.appendChild(card);
  }

  const leftFoot = el('span');
  leftFoot.appendChild(document.createTextNode('100% free open-source tools — zero login, zero paywalls. '));
  const ghLink = el('a', '', 'github.com/BlackBadHope');
  ghLink.href = 'https://github.com/BlackBadHope';
  ghLink.target = '_blank';
  ghLink.rel = 'noopener noreferrer';
  leftFoot.appendChild(ghLink);

  const rightFoot = el('span');
  rightFoot.appendChild(document.createTextNode('Open to remote AI infrastructure engineering & consulting: '));
  const mailHref = `mailto:${offers.support_email || 'support@integrityharness.dev'}`;
  if (isSafeExternalUrl(mailHref)) {
    const mailLink = el('a', '', offers.support_email || 'support@integrityharness.dev');
    mailLink.href = mailHref;
    rightFoot.appendChild(mailLink);
  }

  foot.append(leftFoot, rightFoot);
}

function buildOfflineSampleJson() {
  const baseTs = Date.now();
  const iso = (hoursAgo) => new Date(baseTs - hoursAgo * 3600 * 1000).toISOString();
  return JSON.stringify(
    {
      repo: 'acme/sample-agent-service',
      stars: 1420,
      prs: [
        {
          number: 410,
          title: 'feat: rewrite billing retry queue',
          state: 'closed',
          merged_at: iso(36),
          created_at: iso(40),
          updated_at: iso(36),
          user: { login: 'claude-agent[bot]', type: 'Bot' },
          head: { ref: 'claude/rewrite-retry-queue' },
          body: 'Generated with Claude Code',
        },
        {
          number: 411,
          title: 'fix: patch deadlock in billing retry queue',
          state: 'closed',
          merged_at: iso(29),
          created_at: iso(30),
          updated_at: iso(29),
          user: { login: 'claude-agent[bot]', type: 'Bot' },
          head: { ref: 'claude/fix-deadlock' },
          body: 'Co-Authored-By: Claude <claude-bot@example.com>',
        },
        {
          number: 412,
          title: 'Revert "feat: rewrite billing retry queue"',
          state: 'closed',
          merged_at: iso(24),
          created_at: iso(25),
          updated_at: iso(24),
          user: { login: 'alice-sre', type: 'User' },
          head: { ref: 'revert-410' },
          body: 'Rolling back runaway retry storm.',
        },
        {
          number: 413,
          title: 'chore: speculative agent refactor of webhook parser',
          state: 'closed',
          merged_at: null,
          created_at: iso(20),
          updated_at: iso(18),
          user: { login: 'codex-bot', type: 'Bot' },
          head: { ref: 'codex/webhook-refactor' },
          body: 'Generated by Codex',
        },
        {
          number: 414,
          title: 'chore(deps): bump vitest from 2.1.0 to 2.1.3',
          state: 'closed',
          merged_at: iso(10),
          created_at: iso(12),
          updated_at: iso(10),
          user: { login: 'dependabot[bot]', type: 'Bot' },
          head: { ref: 'dependabot/npm/vitest' },
          body: 'Bumps vitest.',
        },
      ],
      details: {
        410: {
          files: [{ filename: 'src/billing/retryQueue.ts', additions: 140, deletions: 42, patch: '@@ -12,18 +12,48 @@' }],
          reviews: [],
        },
        411: {
          files: [{ filename: 'src/billing/retryQueue.ts', additions: 22, deletions: 11, patch: '@@ -18,12 +18,22 @@' }],
          reviews: [],
        },
        412: {
          files: [{ filename: 'src/billing/retryQueue.ts', additions: 42, deletions: 140, patch: '@@ -12,48 +12,18 @@' }],
          reviews: [{ user: { login: 'bob-staff', type: 'User' }, state: 'APPROVED' }],
        },
      },
    },
    null,
    2
  );
}

async function handleLiveScan(ev) {
  ev.preventDefault();
  const input = document.getElementById('repo-input');
  const submitBtn = document.getElementById('btn-live-scan');
  const rateMeta = document.getElementById('rate-limit-meta');

  const check = validateRepoSlug(input.value);
  if (!check.valid) {
    showStatus('live-scan-status', 'error', check.error);
    input.focus();
    return;
  }

  if (state.scanAbort) {
    state.scanAbort.abort();
  }
  state.scanAbort = new AbortController();

  submitBtn.disabled = true;
  showStatus('live-scan-status', 'info', `Starting direct client-side GitHub scan for ${check.slug}…`);

  try {
    const report = await fetchGitHubRepoForensics(check.slug, {
      token: state.inMemoryPat,
      assumptions: state.assumptions,
      signal: state.scanAbort.signal,
      onProgress: (msg) => showStatus('live-scan-status', 'info', msg),
    });

    upsertReport(report);
    const liveSlopText =
      report.burn.slop_index !== null && report.burn.slop_index !== undefined
        ? `Slop ${report.burn.slop_index}/100 (${report.burn.grade}), bounded ${formatUsdFull(report.burn.total_monthly_burn_usd)}/mo burn`
        : `Grade N/A (${report.burn.verdict})`;
    const sc = report.scan_completeness;
    if (sc && (sc.partial || sc.incomplete)) {
      showStatus(
        'live-scan-status',
        'error',
        `Partial live scan for ${report.repo}: ${liveSlopText}. ${sc.warning}`
      );
    } else {
      showStatus(
        'live-scan-status',
        'ok',
        `Live scan complete for ${report.repo}: ${liveSlopText}. Forensic X-Ray and Guardrails updated.`
      );
    }

    if (report.rate_limit && report.rate_limit.remaining !== null) {
      rateMeta.textContent = `GitHub API quota remaining in this browser: ${report.rate_limit.remaining} / ${report.rate_limit.limit}`;
      rateMeta.classList.remove('is-hidden');
    }

    document.getElementById('xray-detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    showStatus('live-scan-status', 'error', err?.message || 'GitHub scan failed. Check repo name or rate limit.');
  } finally {
    submitBtn.disabled = false;
  }
}

function handleOfflineAnalyze(rawText) {
  try {
    const report = parseOfflinePayload(rawText, state.assumptions);
    upsertReport(report);
    const offSlopText =
      report.burn.slop_index !== null && report.burn.slop_index !== undefined
        ? `Slop ${report.burn.slop_index}/100 (${report.burn.grade})`
        : `Grade N/A (${report.burn.verdict})`;
    showStatus(
      'offline-status',
      'ok',
      `Offline local analysis complete (0 network requests): ${report.repo} — ${report.sample.total_prs_fetched} PRs, ${offSlopText}.`
    );
    document.getElementById('xray-detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    showStatus('offline-status', 'error', err?.message || 'Unable to parse offline PR JSON.');
  }
}

function wireEvents() {
  // Cost sliders
  const onSliderChange = () => {
    state.assumptions.ciCostPerMinUsd = Number(document.getElementById('slider-ci-cost').value);
    state.assumptions.ciMinutesPerRun = Number(document.getElementById('slider-ci-min').value);
    state.assumptions.reviewerHourlyUsd = Number(document.getElementById('slider-rev-hr').value);
    recomputeAllBurn();
    renderFormulaSummary();
    renderAggregateTelemetry();
    renderLeaderboard();
    renderXrayDetail();
    syncRepoSelector();
    renderGuardrails();
  };

  document.getElementById('slider-ci-cost').addEventListener('input', onSliderChange);
  document.getElementById('slider-ci-min').addEventListener('input', onSliderChange);
  document.getElementById('slider-rev-hr').addEventListener('input', onSliderChange);

  document.getElementById('btn-reset-assumptions').addEventListener('click', () => {
    state.assumptions = { ...DEFAULT_COST_ASSUMPTIONS };
    document.getElementById('slider-ci-cost').value = String(DEFAULT_COST_ASSUMPTIONS.ciCostPerMinUsd);
    document.getElementById('slider-ci-min').value = String(DEFAULT_COST_ASSUMPTIONS.ciMinutesPerRun);
    document.getElementById('slider-rev-hr').value = String(DEFAULT_COST_ASSUMPTIONS.reviewerHourlyUsd);
    onSliderChange();
  });

  // Leaderboard filter & sort
  document.getElementById('leaderboard-filter').addEventListener('input', (ev) => {
    state.filterText = ev.target.value || '';
    renderLeaderboard();
  });

  for (const btn of document.querySelectorAll('.sort-btn')) {
    btn.addEventListener('click', () => {
      state.sortKey = btn.dataset.sort || 'slop';
      for (const b of document.querySelectorAll('.sort-btn')) {
        const active = b === btn;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      }
      renderLeaderboard();
    });
  }

  // Copy shareable deep link (?repo=owner/repo)
  document.getElementById('btn-copy-deeplink').addEventListener('click', (ev) => {
    const report = getSelectedReport();
    if (!report || report.source_mode === 'offline_json') return;
    const url = buildDeepLinkUrl(report.repo, window.location.origin);
    copyWithFeedback(ev.currentTarget, url);
  });

  // Jump from X-Ray to Guardrails
  document.getElementById('btn-xray-guardrails').addEventListener('click', () => {
    renderGuardrails();
    document.getElementById('guardrails').scrollIntoView({ behavior: 'smooth', block: 'start' });
  });

  // Live GitHub Scanner
  document.getElementById('live-scan-form').addEventListener('submit', handleLiveScan);

  for (const chip of document.querySelectorAll('.chip-btn')) {
    chip.addEventListener('click', () => {
      document.getElementById('repo-input').value = chip.dataset.repo || '';
      document.getElementById('repo-input').focus();
    });
  }

  const patInput = document.getElementById('pat-input');
  patInput.addEventListener('input', () => {
    state.inMemoryPat = patInput.value.trim();
  });
  const wipePatMemory = () => {
    state.inMemoryPat = '';
    if (patInput) patInput.value = '';
  };
  window.addEventListener('pagehide', wipePatMemory);
  window.addEventListener('beforeunload', wipePatMemory);
  document.getElementById('btn-clear-pat').addEventListener('click', () => {
    wipePatMemory();
    showStatus('live-scan-status', 'info', 'In-memory GitHub token cleared.');
  });

  // Offline Drop & Paste
  const dropZone = document.getElementById('drop-zone');
  const fileInput = document.getElementById('offline-file-input');
  const textArea = document.getElementById('offline-json-text');

  textArea.addEventListener('input', () => {
    state.offlineFullPayload = null;
  });

  const readDroppedFile = (file) => {
    if (!file) return;
    if (file.size > 15 * 1024 * 1024) {
      showStatus('offline-status', 'error', 'File exceeds 15 MB browser limit.');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = String(reader.result || '');
      state.offlineFullPayload = content;
      const truncated = content.length > 50000;
      textArea.value = truncated
        ? `${content.slice(0, 50000)}\n/* Preview truncated at 50 KB — full ${(content.length / 1024).toFixed(0)} KB payload is loaded in memory */`
        : content;
      handleOfflineAnalyze(content);
    };
    reader.onerror = () => showStatus('offline-status', 'error', 'Failed to read local file.');
    reader.readAsText(file);
  };

  dropZone.addEventListener('click', () => fileInput.click());
  dropZone.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' || ev.key === ' ') {
      ev.preventDefault();
      fileInput.click();
    }
  });
  fileInput.addEventListener('change', () => readDroppedFile(fileInput.files?.[0]));

  dropZone.addEventListener('dragover', (ev) => {
    ev.preventDefault();
    dropZone.classList.add('is-dragover');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('is-dragover'));
  dropZone.addEventListener('drop', (ev) => {
    ev.preventDefault();
    dropZone.classList.remove('is-dragover');
    readDroppedFile(ev.dataTransfer?.files?.[0]);
  });

  document.getElementById('btn-analyze-offline').addEventListener('click', () => {
    const payload = state.offlineFullPayload !== null ? state.offlineFullPayload : textArea.value;
    handleOfflineAnalyze(payload);
  });

  document.getElementById('btn-load-sample-offline').addEventListener('click', () => {
    const sample = buildOfflineSampleJson();
    state.offlineFullPayload = null;
    textArea.value = sample;
    handleOfflineAnalyze(sample);
  });

  // Guardrail selectors, stack & tabs
  document.getElementById('guardrail-repo-select').addEventListener('change', (ev) => {
    state.selectedRepoKey = ev.target.value;
    renderLeaderboard();
    renderXrayDetail();
    renderGuardrails();
  });

  for (const btn of document.querySelectorAll('.stack-btn')) {
    btn.addEventListener('click', () => {
      state.activeStack = btn.dataset.stack || 'claude-code';
      for (const b of document.querySelectorAll('.stack-btn')) {
        const active = b === btn;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', String(active));
      }
      renderGuardrails();
    });
  }

  const tabs = ['yaml', 'precommit', 'badge', 'markdown'];
  const activateTab = (target, focusBtn = false) => {
    state.activeTab = target;
    for (const t of tabs) {
      const b = document.getElementById(`tab-${t}`);
      const p = document.getElementById(`panel-${t}`);
      const active = t === target;
      b.classList.toggle('is-active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
      b.setAttribute('tabindex', active ? '0' : '-1');
      p.classList.toggle('is-hidden', !active);
      if (active && focusBtn) b.focus();
    }
  };
  for (const tabBtn of document.querySelectorAll('.tab-btn')) {
    tabBtn.addEventListener('click', () => {
      activateTab(tabBtn.dataset.tab || 'yaml', false);
    });
    tabBtn.addEventListener('keydown', (ev) => {
      const idx = tabs.indexOf(tabBtn.dataset.tab || 'yaml');
      if (idx < 0) return;
      if (ev.key === 'ArrowRight') {
        ev.preventDefault();
        activateTab(tabs[(idx + 1) % tabs.length], true);
      } else if (ev.key === 'ArrowLeft') {
        ev.preventDefault();
        activateTab(tabs[(idx - 1 + tabs.length) % tabs.length], true);
      } else if (ev.key === 'Home') {
        ev.preventDefault();
        activateTab(tabs[0], true);
      } else if (ev.key === 'End') {
        ev.preventDefault();
        activateTab(tabs[tabs.length - 1], true);
      }
    });
  }

  // Copy & Download actions
  document.getElementById('btn-copy-yaml').addEventListener('click', (ev) => {
    copyWithFeedback(ev.currentTarget, document.getElementById('out-yaml').textContent);
  });
  document.getElementById('btn-dl-yaml').addEventListener('click', () => {
    downloadTextFile('prburn-gate.yml', document.getElementById('out-yaml').textContent, 'text/yaml;charset=utf-8');
  });

  document.getElementById('btn-copy-precommit').addEventListener('click', (ev) => {
    copyWithFeedback(ev.currentTarget, document.getElementById('out-precommit').textContent);
  });
  document.getElementById('btn-dl-precommit').addEventListener('click', () => {
    downloadTextFile('prburn-precommit.sh', document.getElementById('out-precommit').textContent, 'text/x-shellscript;charset=utf-8');
  });

  document.getElementById('btn-copy-badge-md').addEventListener('click', (ev) => {
    copyWithFeedback(ev.currentTarget, document.getElementById('out-badge-md').textContent);
  });
  document.getElementById('btn-dl-badge').addEventListener('click', () => {
    const report = getSelectedReport();
    if (!report) return;
    downloadTextFile('prburn-badge.svg', generateSvgBadge(report), 'image/svg+xml;charset=utf-8');
  });

  document.getElementById('btn-copy-markdown').addEventListener('click', (ev) => {
    copyWithFeedback(ev.currentTarget, document.getElementById('out-markdown').textContent);
  });
}

function renderPricingFallback() {
  const grid = document.getElementById('pricing-grid');
  const foot = document.getElementById('pricing-footer-note');
  clearNode(grid);
  clearNode(foot);

  const box = el('div', 'status-banner status-info');
  box.appendChild(
    document.createTextNode(
      'Unable to load the open-source catalog (/offers.json). Refresh to retry, browse github.com/BlackBadHope, or contact '
    )
  );
  const mail = el('a', '', 'support@integrityharness.dev');
  mail.href = 'mailto:support@integrityharness.dev';
  box.appendChild(mail);
  box.appendChild(document.createTextNode(' for open-source questions or remote engineering inquiries.'));
  grid.appendChild(box);
}

async function bootstrap() {
  renderFormulaSummary();
  wireEvents();

  const deepLinkRepo = parseDeepLinkRepo(window.location.search);
  let deepLinkMatched = false;

  // Load benchmark dataset and verified offers in parallel
  const [benchRes, offersRes] = await Promise.allSettled([
    fetch('/benchmarks.json', { cache: 'no-cache' }),
    fetch('/offers.json', { cache: 'no-cache' }),
  ]);

  if (benchRes.status === 'fulfilled' && benchRes.value.ok) {
    try {
      const data = await benchRes.value.json();
      state.benchmarkBundle = data;
      state.reports = Array.isArray(data.repos) ? data.repos.map((r) => ({ ...r })) : [];
      recomputeAllBurn();

      const stamp = typeof data.generated_at_utc === 'string'
        ? `Snapshot ${data.generated_at_utc.slice(0, 10)} UTC`
        : 'Live snapshot ready';
      document.getElementById('benchmark-stamp').textContent = stamp;

      if (state.reports.length > 0) {
        if (deepLinkRepo) {
          const matched = state.reports.find((r) => r.repo.toLowerCase() === deepLinkRepo.toLowerCase());
          if (matched) {
            state.selectedRepoKey = matched.repo;
            deepLinkMatched = true;
          } else {
            state.selectedRepoKey = state.reports[0].repo;
          }
        } else {
          state.selectedRepoKey = state.reports[0].repo;
        }
      }
      renderAggregateTelemetry();
      renderLeaderboard();
      renderXrayDetail();
      syncRepoSelector();
      renderGuardrails();
      hideStatus('leaderboard-status');

      if (deepLinkMatched) {
        document.getElementById('xray-detail').scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    } catch {
      showStatus('leaderboard-status', 'error', 'Benchmark JSON could not be parsed. Use Live GitHub X-Ray or Offline Drop below.');
    }
  } else {
    document.getElementById('benchmark-stamp').textContent = 'Offline mode';
    showStatus('leaderboard-status', 'error', 'Benchmark snapshot unavailable. Run Live GitHub X-Ray or Offline Drop below.');
  }

  // Safely pre-fill #repo-input for non-benchmarked ?repo= deep links (never auto-fire external GitHub API calls)
  if (deepLinkRepo && !deepLinkMatched) {
    const repoInput = document.getElementById('repo-input');
    repoInput.value = deepLinkRepo;
    showStatus(
      'live-scan-status',
      'info',
      `Deep link loaded for ${deepLinkRepo}. Click "Run Live X-Ray" to scan directly from your browser.`
    );
    document.getElementById('scanner').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  if (offersRes.status === 'fulfilled' && offersRes.value.ok) {
    try {
      const offers = await offersRes.value.json();
      renderPricing(offers);
    } catch {
      renderPricingFallback();
    }
  } else {
    renderPricingFallback();
  }
}

bootstrap();
