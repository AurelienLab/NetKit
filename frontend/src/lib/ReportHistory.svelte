<script lang="ts">
  // Session history of a one-off tool: clicking a row shows that report again.
  import { time } from './format'
  import { MAX_REPORTS, showReport, type ReportItem, type ReportTool } from './state.svelte'

  let {
    tool,
    items,
    currentId,
  }: { tool: ReportTool; items: ReportItem<unknown>[]; currentId: number } = $props()
</script>

<section class="panel history" aria-labelledby="hist-{tool}">
  <div class="panel-head">
    <h2 id="hist-{tool}">Historique</h2>
    <span class="muted small">{items.length} / {MAX_REPORTS} dernières requêtes de la session</span>
  </div>
  <ul>
    {#each items as item (item.id)}
      <li>
        <button
          class="hrow"
          class:current={item.id === currentId}
          aria-current={item.id === currentId ? 'true' : undefined}
          onclick={() => showReport(tool, item.id)}
        >
          <span class="htime mono muted">{time(item.at)}</span>
          <span class="hlabel mono">{item.label}</span>
          <span class="hsum muted">{item.summary}</span>
        </button>
      </li>
    {/each}
  </ul>
</section>

<style>
  .small {
    font-size: 12.5px;
  }
  ul {
    list-style: none;
    margin: 0;
    padding: 0;
  }
  .hrow {
    display: grid;
    grid-template-columns: 70px minmax(120px, 260px) minmax(0, 1fr);
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 7px 10px;
    font: inherit;
    font-size: 13px;
    color: var(--text);
    text-align: left;
    background: none;
    border: none;
    border-radius: var(--radius-sm);
    cursor: pointer;
  }
  .hrow:hover {
    background: #1b2430;
  }
  .hrow.current {
    background: #1b2734;
    box-shadow: inset 2px 0 0 var(--accent);
  }
  .hlabel,
  .hsum {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
