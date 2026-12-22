import { Briefcase, CheckCircle2, MapPin, Shield } from 'lucide-react';
import { CAREER_TIMELINE } from '../data/profile';

export function CareerTimeline() {
  return (
    <section id="career-timeline" className="py-14">
      <div className="mx-auto max-w-7xl px-4">
        <div className="mb-10 flex flex-col gap-2 md:flex-row md:items-end md:justify-between">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
              Career Progression · NDA-Safe Enterprise Reference Impact
            </div>
            <h2 className="mt-1 text-2xl font-bold tracking-tight text-ink sm:text-3xl">
              From ERP Software Engineering to Enterprise Security Architecture
            </h2>
          </div>
          <span className="badge-static badge-pass self-start md:self-auto">
            <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            Zero Proprietary Employer Data Disclosed
          </span>
        </div>

        <div className="relative space-y-6 before:absolute before:bottom-3 before:left-4 before:top-3 before:w-px before:bg-hairline-strong md:before:left-6">
          {CAREER_TIMELINE.map((item) => (
            <article key={item.id} className="relative pl-12 md:pl-16">
              <div
                className={`absolute left-1.5 top-5 flex h-6 w-6 items-center justify-center rounded-full border md:left-3.5 ${
                  item.isCurrent
                    ? 'border-action bg-action-soft text-action'
                    : 'border-hairline-strong bg-surface text-pass-fg'
                }`}
              >
                <Briefcase className="h-3 w-3" aria-hidden="true" />
              </div>

              <div className="rounded-xl border border-hairline bg-surface p-5 shadow-2xs sm:p-6">
                <div className="flex flex-col gap-2 sm:flex-row sm:items-start sm:justify-between">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-lg font-bold text-ink">{item.role}</h3>
                      {item.isCurrent && <span className="badge-static badge-info">CURRENT ROLE</span>}
                    </div>
                    <div className="mt-0.5 text-sm font-medium text-ink-muted">
                      {item.industryContext}
                    </div>
                  </div>

                  <div className="flex flex-col font-mono text-xs text-ink-muted sm:items-end">
                    <span className="font-semibold text-ink-body">{item.period}</span>
                    <span className="inline-flex items-center gap-1 text-xs">
                      <MapPin className="h-3 w-3 text-ink-subtle" aria-hidden="true" />
                      {item.location}
                    </span>
                  </div>
                </div>

                <p className="mt-3 text-sm leading-relaxed text-ink-body">{item.summary}</p>

                <ul className="mt-4 grid gap-2.5 md:grid-cols-2">
                  {item.keyDeliverables.map((deliverable) => (
                    <li
                      key={deliverable}
                      className="flex items-start gap-2 rounded-lg border border-hairline bg-well/40 p-3 text-sm leading-relaxed text-ink-body"
                    >
                      <CheckCircle2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-pass-fg"
                        aria-hidden="true"
                      />
                      <span>{deliverable}</span>
                    </li>
                  ))}
                </ul>

                <div className="mt-4 flex flex-wrap gap-1.5 pt-1">
                  {item.domains.map((domain) => (
                    <span key={domain} className="badge-static">
                      {domain}
                    </span>
                  ))}
                </div>
              </div>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
