import { useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  Lock,
  Mail,
  Send,
  ShieldCheck,
} from 'lucide-react';
import { EXECUTIVE_PROFILE } from '../data/profile';
import { submitSecureContact } from '../services/api';
import type { ContactDispatchResponse } from '../types/telemetry';

export function ContactFooter() {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [organization, setOrganization] = useState('');
  const [subject, setSubject] = useState(
    'Enterprise Security Architecture / Advisory Inquiry'
  );
  const [message, setMessage] = useState('');
  const [websiteHoneypot, setWebsiteHoneypot] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [dispatchResult, setDispatchResult] = useState<ContactDispatchResponse | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    setErrorMsg(null);
    setDispatchResult(null);
    setSubmitting(true);

    try {
      const response = await submitSecureContact({
        name,
        email,
        organization,
        subject,
        message,
        websiteHoneypot,
      });
      setDispatchResult(response);
      setMessage('');
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Unable to complete edge contact validation.'
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <footer id="secure-contact" className="border-t border-hairline bg-well/40 pb-10 pt-14">
      <div className="mx-auto max-w-7xl px-4">
        <div className="grid gap-10 lg:grid-cols-12">
          {/* Left: channels & architecture notes */}
          <div className="space-y-5 lg:col-span-5">
            <div>
              <div className="font-mono text-xs font-semibold uppercase tracking-wider text-ink-muted">
                Zero-Trust Edge Ingress · POST /api/contact
              </div>
              <h2 className="mt-1 text-2xl font-bold tracking-tight text-ink">
                Initiate Secure Architecture Dialogue
              </h2>
              <p className="mt-2 text-sm leading-relaxed text-ink-body">
                Available for Principal/Senior Security Architecture leadership, Multi-Cloud &amp;
                Zero-Trust transformations, AI-assisted SecOps advisory, and Indonesian regulatory
                readiness (ISO 27001/27701, UU PDP, BI-PJP, OJK, PCI-DSS).
              </p>
            </div>

            <div className="space-y-2.5 text-sm">
              <a
                href={`mailto:${EXECUTIVE_PROFILE.email}`}
                className="btn-secondary w-full justify-between"
              >
                <span className="inline-flex items-center gap-2.5 font-mono text-xs">
                  <Mail className="h-4 w-4 text-ink-subtle" aria-hidden="true" />
                  {EXECUTIVE_PROFILE.email}
                </span>
                <ExternalLink className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              </a>

              <a
                href={EXECUTIVE_PROFILE.linkedinUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="btn-secondary w-full justify-between"
              >
                <span className="font-mono text-xs">LinkedIn · /in/arbi-alimansyah</span>
                <ExternalLink className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              </a>

              <a
                href={EXECUTIVE_PROFILE.githubUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="btn-secondary w-full justify-between"
              >
                <span className="font-mono text-xs">GitHub / GitLab · @arbi-alimansyah</span>
                <ExternalLink className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              </a>
            </div>

            <div className="rounded-xl border border-hairline bg-surface p-4 font-mono text-xs text-ink-muted">
              <div className="flex items-center gap-1.5 font-semibold text-ink">
                <Lock className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                Edge Endpoint Security Controls:
              </div>
              <div className="mt-1.5 space-y-1">
                <div>• 32KB max payload middleware guard (HTTP 413 protection)</div>
                <div>• Server-side HTML entity &amp; control-char XSS sanitization</div>
                <div>• Privacy-preserving SHA-256 hashed IP KV rate limiting ready</div>
                <div>• Cloudflare Turnstile siteverify scaffold + bot honeypot trap</div>
              </div>
            </div>
          </div>

          {/* Right: contact form */}
          <div className="lg:col-span-7">
            <form
              onSubmit={handleSubmit}
              className="space-y-4 rounded-xl border border-hairline bg-surface p-6 shadow-card"
              noValidate
            >
              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label htmlFor="contact-name" className="mb-1.5 block text-sm font-medium text-ink">
                    Full Name *
                  </label>
                  <input
                    id="contact-name"
                    type="text"
                    required
                    minLength={2}
                    maxLength={80}
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="e.g. Budi Santoso"
                    className="field-input"
                  />
                </div>

                <div>
                  <label htmlFor="contact-email" className="mb-1.5 block text-sm font-medium text-ink">
                    Corporate or Personal Email *
                  </label>
                  <input
                    id="contact-email"
                    type="email"
                    required
                    maxLength={120}
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="name@enterprise.co.id"
                    className="field-input"
                  />
                </div>
              </div>

              <div className="grid gap-4 sm:grid-cols-2">
                <div>
                  <label htmlFor="contact-org" className="mb-1.5 block text-sm font-medium text-ink">
                    Organization (Optional)
                  </label>
                  <input
                    id="contact-org"
                    type="text"
                    maxLength={100}
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Enterprise / Fintech / Holding"
                    className="field-input"
                  />
                </div>

                <div>
                  <label
                    htmlFor="contact-subject"
                    className="mb-1.5 block text-sm font-medium text-ink"
                  >
                    Subject *
                  </label>
                  <input
                    id="contact-subject"
                    type="text"
                    required
                    minLength={3}
                    maxLength={120}
                    value={subject}
                    onChange={(e) => setSubject(e.target.value)}
                    className="field-input"
                  />
                </div>
              </div>

              {/* Hidden anti-bot honeypot */}
              <div className="hidden" aria-hidden="true">
                <label htmlFor="contact-website-hp">Leave blank</label>
                <input
                  id="contact-website-hp"
                  type="text"
                  tabIndex={-1}
                  autoComplete="off"
                  value={websiteHoneypot}
                  onChange={(e) => setWebsiteHoneypot(e.target.value)}
                />
              </div>

              <div>
                <label htmlFor="contact-message" className="mb-1.5 block text-sm font-medium text-ink">
                  Architectural Context / Message (15–2000 chars) *
                </label>
                <textarea
                  id="contact-message"
                  rows={4}
                  required
                  minLength={15}
                  maxLength={2000}
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  placeholder="Describe the security architecture role, multi-cloud transformation, or regulatory compliance initiative..."
                  className="field-input"
                />
              </div>

              {/* Turnstile scaffold badge */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-hairline bg-well/60 px-3.5 py-2.5 text-xs">
                <span className="inline-flex items-center gap-2 text-ink-muted">
                  <ShieldCheck className="h-4 w-4 text-pass-fg" aria-hidden="true" />
                  Cloudflare Turnstile Challenge Protection
                </span>
                <span className="badge-static badge-info">EDGE SITEVERIFY READY</span>
              </div>

              {errorMsg && (
                <div className="flex items-start gap-2 rounded-lg border border-crit-bd bg-crit-bg p-3 text-sm text-crit-fg">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{errorMsg}</span>
                </div>
              )}

              {dispatchResult && (
                <div className="space-y-1.5 rounded-lg border border-pass-bd bg-pass-bg p-3.5 text-sm text-ink-body">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono font-semibold text-pass-fg">
                    <span className="inline-flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                      DISPATCH VERIFIED AT EDGE ({dispatchResult.edgeColo})
                    </span>
                    <span>{dispatchResult.dispatchId}</span>
                  </div>
                  <p>{dispatchResult.message}</p>
                  <div className="font-mono text-xs text-ink-muted">
                    Controls: {dispatchResult.securityControls.join(' · ')}
                  </div>
                </div>
              )}

              <button type="submit" disabled={submitting} className="btn-primary w-full">
                <Send className="h-4 w-4" aria-hidden="true" />
                {submitting
                  ? 'Validating & Sanitizing at Cloudflare Edge...'
                  : 'Transmit via Zero-Trust Edge'}
              </button>
            </form>
          </div>
        </div>

        {/* NDA disclaimer */}
        <div className="mt-12 border-t border-hairline pt-6 text-sm text-ink-muted">
          <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
            <p className="max-w-3xl leading-relaxed">
              <strong className="font-mono text-ink">NDA &amp; TELEMETRY DISCLAIMER:</strong> All
              architecture diagrams, SIEM/SOAR incident payloads, CVE references, CI/CD logs, and
              Zero-Trust policies presented in this application are generalized enterprise reference
              architectures and synthetic mock telemetry created strictly to demonstrate
              architectural capability—containing zero confidential or proprietary employer data.
            </p>
            <div className="shrink-0 font-mono text-xs text-ink-subtle">
              © {new Date().getFullYear()} {EXECUTIVE_PROFILE.name} · Engineered for Cloudflare Pages
            </div>
          </div>
        </div>
      </div>
    </footer>
  );
}
