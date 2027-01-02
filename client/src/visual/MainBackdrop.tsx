/** Quiet shared backdrop for the signed-in workspace. Reuses the capped,
 * reduced-motion-aware renderers from onboarding. */
import { useEffect, useRef } from 'react';
import { useChannelsStore } from '@/stores/channels';
import { mountMatrixRain } from './matrix-rain';
import { MonolithStage } from './MonolithStage';

export function MainBackdrop({ chat }: { chat: boolean }) {
  const rainRef = useRef<HTMLCanvasElement>(null);
  // Empty conversations render their own ambient scene. Unmount this one so
  // the two don't draw at the same time.
  const emptyConversation = useChannelsStore((s) =>
    chat && (!s.activeChannelId || s.historyLoading || !!s.historyError || (s.messages.length === 0 && !s.loadingOlder)),
  );

  useEffect(() => {
    if (emptyConversation || !rainRef.current) return;
    let rain: ReturnType<typeof mountMatrixRain> | null = null;
    try {
      rain = mountMatrixRain(rainRef.current, { fps: 20, unfocusedFps: 10, intensity: 0.32, cursorReveal: false });
    } catch {
      rain = null;
    }
    return () => { rain?.destroy(); };
  }, [emptyConversation]);

  if (emptyConversation) return null;
  return (
    <div className="annex-main-backdrop" aria-hidden="true">
      <canvas ref={rainRef} className="annex-matrix-rain" aria-hidden="true" data-annex-rain="" />
      <div className="annex-main-backdrop__monolith">
        <MonolithStage count={2} tierPulse={1} charge={0.7} excitement={0.05} subtle />
      </div>
    </div>
  );
}
