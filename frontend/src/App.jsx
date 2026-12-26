import React, { useCallback } from "react";
import { AnimatePresence, MotionConfig, motion } from "framer-motion";
import { useAegisTelemetry } from "./hooks/useAegisTelemetry";
import NavRail from "./components/NavRail";
import TopHeader from "./components/TopHeader";
import TelemetryRibbon from "./components/TelemetryRibbon";
import EventStream from "./components/EventStream";
import LiveTopology from "./components/LiveTopology";
import FlightRecorder from "./components/FlightRecorder";
import AnalyticsTab from "./components/AnalyticsTab";
import RulesTab from "./components/RulesTab";
import KernelTab from "./components/KernelTab";
import FreezeModal from "./components/FreezeModal";
import TriageDrawer from "./components/TriageDrawer";
import { matchesEventFilters, selectBestEvent } from "./lib/telemetry";

export default function App() {
  const t = useAegisTelemetry();

  const applyFilterFocus = useCallback(
    (nextFilters, pin) => {
      const matched = t.displayedEvents.filter((ev) => matchesEventFilters(ev, nextFilters, t.displayedEvents));
      if (matched.length) {
        const best = selectBestEvent(matched);
        if (best) {
          t.selectEventRow(best);
          if (!pin) t.setUserPinnedEvent(false);
        }
      }
    },
    [t]
  );

  const handleToggleKpiFilter = useCallback(
    (filterKey) => {
      const next = t.activeFilter === filterKey ? "all" : filterKey;
      t.setActiveFilter(next);
      if (next !== "all") {
        applyFilterFocus(
          {
            activeFilter: next,
            activeZoneFilter: t.activeZoneFilter,
            activeStageFilter: t.activeStageFilter,
            activeNodeFilter: t.activeNodeFilter,
            searchQuery: t.searchQuery,
          },
          true
        );
      }
    },
    [applyFilterFocus, t]
  );

  const handleToggleStage = useCallback(
    (stageId) => {
      const nextStage = t.activeStageFilter === stageId ? null : stageId;
      t.setActiveStageFilter(nextStage);
      if (nextStage !== null) {
        t.setActiveNodeFilter(null);
        t.setActiveZoneFilter(null);
        applyFilterFocus(
          {
            activeFilter: t.activeFilter,
            activeZoneFilter: null,
            activeStageFilter: nextStage,
            activeNodeFilter: null,
            searchQuery: t.searchQuery,
          },
          true
        );
      } else {
        t.setUserPinnedEvent(false);
      }
    },
    [applyFilterFocus, t]
  );

  const handleToggleZone = useCallback(
    (zone) => {
      const nextZone = t.activeZoneFilter === zone ? null : zone;
      t.setActiveZoneFilter(nextZone);
      if (nextZone) {
        t.setActiveStageFilter(null);
        t.setActiveNodeFilter(null);
        applyFilterFocus(
          {
            activeFilter: t.activeFilter,
            activeZoneFilter: nextZone,
            activeStageFilter: null,
            activeNodeFilter: null,
            searchQuery: t.searchQuery,
          },
          true
        );
      }
    },
    [applyFilterFocus, t]
  );

  const handleClickProcessNode = useCallback(
    (pid) => {
      const same = t.activeNodeFilter?.type === "pid" && t.activeNodeFilter.pid === pid;
      const nextNode = same ? null : { type: "pid", pid };
      t.setSelectedPid(pid);
      t.fetchProcessInternals(pid);
      t.setActiveNodeFilter(nextNode);
      if (nextNode) {
        t.setActiveStageFilter(null);
        t.setActiveZoneFilter(null);
        applyFilterFocus(
          {
            activeFilter: t.activeFilter,
            activeZoneFilter: null,
            activeStageFilter: null,
            activeNodeFilter: nextNode,
            searchQuery: t.searchQuery,
          },
          true
        );
      } else {
        t.setUserPinnedEvent(false);
      }
    },
    [applyFilterFocus, t]
  );

  const handleClickResourceNode = useCallback(
    (res) => {
      const same = t.activeNodeFilter?.type === "resource" && t.activeNodeFilter.id === res.id;
      const nextNode = same
        ? null
        : {
            type: "resource",
            id: res.id,
            kind: res.kind,
            label: res.label,
            dir: res.dir,
            isBurst: res.isBurst,
            fromPid: res.fromPid,
          };
      t.setActiveNodeFilter(nextNode);
      if (nextNode) {
        t.setActiveStageFilter(null);
        t.setActiveZoneFilter(null);
        applyFilterFocus(
          {
            activeFilter: t.activeFilter,
            activeZoneFilter: null,
            activeStageFilter: null,
            activeNodeFilter: nextNode,
            searchQuery: t.searchQuery,
          },
          true
        );
      } else {
        t.setUserPinnedEvent(false);
      }
    },
    [applyFilterFocus, t]
  );

  const enabledRulesCount = t.rules.filter((r) => r.enabled).length;

  return (
    <MotionConfig reducedMotion="user">
      <div
        className={`threat-laser ${t.summary.risk === "MALICIOUS" ? "malicious" : ""} ${t.criticalFlash ? "flash" : ""}`}
        aria-hidden="true"
      />

      <div className="command-shell" id="commandShell">
        <NavRail
          activeTab={t.activeTab}
          onSwitchTab={t.switchTab}
          enabledRulesCount={enabledRulesCount}
          theme={t.theme}
          onToggleTheme={() => t.setTheme((cur) => (cur === "dark" ? "light" : "dark"))}
        />

        <div className="flex flex-col min-w-0 min-h-0 h-screen overflow-hidden">
          <TopHeader
            mode={t.mode}
            connected={t.connected}
            riskLevel={t.summary.risk}
            targetMode={t.targetMode}
            setTargetMode={t.setTargetMode}
            targetInput={t.targetInput}
            setTargetInput={t.setTargetInput}
            profile={t.profile}
            setProfile={t.setProfile}
            scenario={t.scenario}
            setScenario={t.setScenario}
            sessionsList={t.sessionsList}
            activeSessionId={t.activeSessionId}
            onLoadSession={t.loadSession}
            onLaunchTarget={() => t.startSession({ scenarioOverride: null })}
            onRunScenario={(sc) => t.startSession({ scenarioOverride: sc })}
            autoFreeze={t.autoFreeze}
            onToggleAutoFreeze={t.updateAutoFreeze}
          />

          {t.activeTab === "monitor" && (
            <div className="flex-1 min-h-0 flex flex-col overflow-hidden">
              <TelemetryRibbon
                killChain={t.killChain}
                summary={t.summary}
                eventCount={t.displayedEvents.length}
                activeFilter={t.activeFilter}
                onToggleKpiFilter={handleToggleKpiFilter}
                activeStageFilter={t.activeStageFilter}
                onToggleStage={handleToggleStage}
              />

              <main className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-[52fr_48fr] overflow-hidden">
                <EventStream
                  displayedEvents={t.displayedEvents}
                  filteredEvents={t.filteredEvents}
                  activeFilter={t.activeFilter}
                  setActiveFilter={t.setActiveFilter}
                  activeZoneFilter={t.activeZoneFilter}
                  onToggleZone={handleToggleZone}
                  activeStageFilter={t.activeStageFilter}
                  activeNodeFilter={t.activeNodeFilter}
                  onClearExtraFilters={t.clearExtraFilters}
                  searchQuery={t.searchQuery}
                  setSearchQuery={t.setSearchQuery}
                  selectedEventId={t.selectedEventId}
                  selectedEvent={t.selectedEvent}
                  onSelectEventRow={t.selectEventRow}
                  sessionRunning={t.sessionRunning}
                  replayIndex={t.replayIndex}
                  userPinnedEvent={t.userPinnedEvent}
                  profile={t.profile}
                  onAnalyzeThreat={t.runThreatTriage}
                  onControlProcess={t.controlProcess}
                />

                <LiveTopology
                  displayedEvents={t.displayedEvents}
                  processStates={t.processStates}
                  selectedPid={t.selectedPid}
                  selectedEvent={t.selectedEvent}
                  userPinnedEvent={t.userPinnedEvent}
                  activeNodeFilter={t.activeNodeFilter}
                  activeSessionId={t.activeSessionId}
                  speed={t.speed}
                  theme={t.theme}
                  pcbData={t.pcbData}
                  onControlProcess={t.controlProcess}
                  onClickHub={() => {
                    t.switchTab("kernel");
                    t.showToast("Opened eBPF Kernel Inspector.");
                  }}
                  onClickProcessNode={handleClickProcessNode}
                  onClickResourceNode={handleClickResourceNode}
                  onClickEmptyCanvas={() => {
                    if (!t.activeNodeFilter && t.userPinnedEvent) {
                      t.setUserPinnedEvent(false);
                    }
                  }}
                />
              </main>

              <FlightRecorder
                events={t.events}
                displayedEvents={t.displayedEvents}
                replayIndex={t.replayIndex}
                isReplaying={t.isReplaying}
                sessionRunning={t.sessionRunning}
                speed={t.speed}
                onSetSpeed={t.setPlaybackSpeed}
                onToggleReplay={t.toggleReplay}
                onScrub={t.scrubToIndex}
                onReturnLive={t.returnToLive}
                onShowToast={t.showToast}
              />
            </div>
          )}

          {t.activeTab === "analytics" && (
            <AnalyticsTab
              displayedEvents={t.displayedEvents}
              subtab={t.analyticsSubtab}
              setSubtab={t.setAnalyticsSubtab}
              sessionsList={t.sessionsList}
              diffData={t.diffData}
              onRunQuickDiff={t.runQuickDiff}
              onRunCustomDiff={t.runCustomDiff}
              activeBaseline={t.activeBaseline}
              generatedProfile={t.generatedProfile}
              onGenerateBaseline={t.generateBaselineProfile}
              onApplyBaseline={t.applyBaselineProfile}
              theme={t.theme}
            />
          )}

          {t.activeTab === "rules" && (
            <RulesTab
              rules={t.rules}
              ruleProfileFilter={t.ruleProfileFilter}
              setRuleProfileFilter={t.setRuleProfileFilter}
              onToggleRule={t.toggleRule}
              onAddCustomRule={t.addCustomRule}
              onShowToast={t.showToast}
              webhookConfig={t.webhookConfig}
              onSaveWebhook={t.saveWebhookConfig}
              onTestWebhook={t.sendTestWebhook}
              sessionsList={t.sessionsList}
              activeBaseline={t.activeBaseline}
              generatedProfile={t.generatedProfile}
              onGenerateBaseline={t.generateBaselineProfile}
              onApplyBaseline={t.applyBaselineProfile}
            />
          )}

          {t.activeTab === "kernel" && (
            <KernelTab kernelStatus={t.kernelStatus} onUpdateKernelConfig={t.updateKernelConfig} />
          )}
        </div>
      </div>

      <FreezeModal
        activeFreeze={t.activeFreeze}
        onDecision={t.handleFreezeDecision}
        onAnalyzeThreat={t.runThreatTriage}
      />

      <TriageDrawer
        triageState={t.triageState}
        onClose={t.closeTriage}
        onApplyRuleYaml={t.applyRecommendedRuleYaml}
      />

      <AnimatePresence>
        {t.toast && (
          <motion.div
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 8 }}
            transition={{ duration: 0.16 }}
            role="status"
            aria-live="polite"
            className="mono fixed bottom-[62px] right-[18px] z-[1200] px-3.5 py-2 rounded-lg text-[11px]"
            style={{
              background: "var(--bg-header)",
              border: "1px solid var(--hairline-strong)",
              boxShadow: "var(--specular), 0 12px 32px rgba(0,0,0,0.45)",
              color: "var(--text-primary)",
            }}
          >
            {t.toast}
          </motion.div>
        )}
      </AnimatePresence>
    </MotionConfig>
  );
}
