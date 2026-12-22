import { useState } from 'react';
import { Award, Filter, Search, ShieldCheck } from 'lucide-react';
import { CAPABILITIES_MATRIX, CAPABILITY_CATEGORIES } from '../data/profile';
import type { CapabilityCategory } from '../types/telemetry';

export function CapabilitiesMatrix() {
  const [selectedCategory, setSelectedCategory] = useState<CapabilityCategory>('All');
  const [query, setQuery] = useState<string>('');

  const normalizedQuery = query.trim().toLowerCase();

  const filteredItems = CAPABILITIES_MATRIX.filter((item) => {
    const categoryMatches = selectedCategory === 'All' || item.category === selectedCategory;

    if (!categoryMatches) {
      return false;
    }

    if (!normalizedQuery) {
      return true;
    }

    const haystack = [item.name, item.category, item.tier, item.summary, ...item.frameworksOrTools]
      .join(' ')
      .toLowerCase();

    return haystack.includes(normalizedQuery);
  });

  return (
    <section id="capabilities" className="py-14">
      <div className="mx-auto max-w-7xl px-4">
        <div className="mb-8 flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
              Technical Architecture &amp; Regulatory Governance Coverage
            </div>
            <h2 className="mt-1 text-2xl font-bold tracking-tight text-ink sm:text-3xl">
              Capabilities &amp; Compliance Matrix
            </h2>
          </div>

          <div className="relative w-full lg:w-80">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-subtle"
              aria-hidden="true"
            />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter e.g. UU PDP, AliCloud, SBOM, PAM..."
              aria-label="Search capabilities and compliance frameworks"
              className="field-input pl-9 font-mono text-xs"
            />
          </div>
        </div>

        {/* Category segmented filter */}
        <div className="mb-6 flex flex-wrap items-center gap-2">
          <span className="mr-1 inline-flex items-center gap-1 text-sm text-ink-muted">
            <Filter className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
            Domain:
          </span>
          <div className="segmented-track" role="group" aria-label="Capability categories">
            {CAPABILITY_CATEGORIES.map((category) => {
              const active = selectedCategory === category;
              const count =
                category === 'All'
                  ? CAPABILITIES_MATRIX.length
                  : CAPABILITIES_MATRIX.filter((c) => c.category === category).length;

              return (
                <button
                  key={category}
                  type="button"
                  onClick={() => setSelectedCategory(category)}
                  aria-pressed={active}
                  className={`segmented-item ${active ? 'segmented-item-active' : ''}`}
                >
                  <span>{category}</span>
                  <span className="rounded-full bg-well px-1.5 py-0.5 font-mono text-xs text-ink-muted">
                    {count}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Capabilities grid */}
        {filteredItems.length === 0 ? (
          <div className="panel-card p-8 text-center text-sm text-ink-muted">
            No capabilities matched &ldquo;{query}&rdquo; in {selectedCategory}.
            <button
              type="button"
              onClick={() => {
                setSelectedCategory('All');
                setQuery('');
              }}
              className="btn-secondary ml-3 px-3 py-1.5 text-xs"
            >
              Reset filters
            </button>
          </div>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {filteredItems.map((cap) => {
              const tierTone =
                cap.tier === 'Architecture'
                  ? 'badge-info'
                  : cap.tier === 'Engineering'
                  ? 'badge-pass'
                  : 'badge-warn';

              return (
                <div
                  key={cap.id}
                  className="flex flex-col justify-between rounded-xl border border-hairline bg-surface p-4 shadow-2xs"
                >
                  <div>
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs text-ink-subtle">{cap.category}</span>
                      <span className={`badge-static ${tierTone}`}>{cap.tier}</span>
                    </div>

                    <h3 className="mt-2.5 text-sm font-bold leading-snug text-ink">{cap.name}</h3>

                    <p className="mt-2 text-sm leading-relaxed text-ink-body">{cap.summary}</p>
                  </div>

                  <div className="mt-4 flex flex-wrap gap-1 border-t border-hairline pt-3">
                    {cap.frameworksOrTools.map((tag) => (
                      <span key={tag} className="badge-static">
                        {cap.category === 'GRC & Compliance' ? (
                          <Award className="h-3 w-3 text-warn-fg" aria-hidden="true" />
                        ) : (
                          <ShieldCheck className="h-3 w-3 text-ink-subtle" aria-hidden="true" />
                        )}
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </section>
  );
}
