import { useCallback, useEffect, useState } from 'react';
import { ArchitectureLab } from './components/ArchitectureLab';
import { CapabilitiesMatrix } from './components/CapabilitiesMatrix';
import { CareerTimeline } from './components/CareerTimeline';
import { ContactFooter } from './components/ContactFooter';
import { EdgePostureBar } from './components/EdgePostureBar';
import { HeroSection } from './components/HeroSection';
import { fetchEdgeTelemetry } from './services/api';
import type { EdgeTelemetryResponse } from './types/telemetry';

export default function App() {
  const [telemetry, setTelemetry] = useState<EdgeTelemetryResponse | null>(null);
  const [headerLatencyMs, setHeaderLatencyMs] = useState<number | null>(null);
  const [loadingTelemetry, setLoadingTelemetry] = useState<boolean>(true);

  const loadEdgePosture = useCallback(async () => {
    setLoadingTelemetry(true);
    const result = await fetchEdgeTelemetry();
    setTelemetry(result.data);
    setHeaderLatencyMs(result.headerEdgeLatencyMs);
    setLoadingTelemetry(false);
  }, []);

  useEffect(() => {
    void loadEdgePosture();
  }, [loadEdgePosture]);

  return (
    <div className="relative min-h-screen bg-canvas text-ink-body">
      {/* Subtle editorial grid & warm radial wash */}
      <div
        aria-hidden="true"
        className="pointer-events-none fixed inset-0 bg-cyber-grid bg-grid-32 cyber-grid-fade"
      />
      <div
        aria-hidden="true"
        className="pointer-events-none fixed -top-52 left-1/2 h-[420px] w-[780px] -translate-x-1/2 rounded-full bg-[#E7DFD2]/60 blur-[150px]"
      />

      <div className="relative z-10">
        <EdgePostureBar
          telemetry={telemetry}
          headerLatencyMs={headerLatencyMs}
          loading={loadingTelemetry}
          onRefresh={() => void loadEdgePosture()}
        />

        <main>
          <HeroSection telemetry={telemetry} />
          <ArchitectureLab telemetry={telemetry} />
          <CareerTimeline />
          <CapabilitiesMatrix />
        </main>

        <ContactFooter />
      </div>
    </div>
  );
}