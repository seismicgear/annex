import { cleanup, render } from '@testing-library/react';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useChannelsStore } from '@/stores/channels';
import type { Message } from '@/types';
import { MainBackdrop } from './MainBackdrop';

const rain = vi.hoisted(() => ({ mount: vi.fn(), destroy: vi.fn() }));
vi.mock('./matrix-rain', () => ({ mountMatrixRain: rain.mount }));
vi.mock('./MonolithStage', () => ({
  MonolithStage: ({ subtle }: { subtle?: boolean }) => <canvas data-testid="monolith" data-subtle={String(subtle)} />,
}));

const message: Message = {
  message_id: 'm1', channel_id: 'c1', sender_pseudonym: 'p1', content: 'Hello',
  reply_to_message_id: null, created_at: '2027-01-01T00:00:00Z',
};

describe('MainBackdrop', () => {
  beforeEach(() => {
    rain.mount.mockReset().mockReturnValue({ destroy: rain.destroy, setIntensity: vi.fn(), frames: () => 0, reducedMotion: () => false });
    rain.destroy.mockReset();
    useChannelsStore.setState({ activeChannelId: 'c1', messages: [message], historyLoading: false, historyError: null, loadingOlder: false });
  });
  afterEach(cleanup);

  it('draws one decorative, low-frame-rate backdrop and removes it on unmount', () => {
    const view = render(<MainBackdrop chat />);
    expect(view.container.querySelector('.annex-main-backdrop')).toHaveAttribute('aria-hidden', 'true');
    expect(rain.mount).toHaveBeenCalledTimes(1);
    expect(rain.mount.mock.calls[0][1]).toMatchObject({ fps: 20, unfocusedFps: 10, cursorReveal: false });
    expect(view.getByTestId('monolith')).toHaveAttribute('data-subtle', 'true');
    view.unmount();
    expect(rain.destroy).toHaveBeenCalledTimes(1);
  });

  it('yields to the empty conversation scene and returns when messages arrive', () => {
    const view = render(<MainBackdrop chat />);
    act(() => { useChannelsStore.setState({ messages: [] }); });
    expect(view.container.querySelector('.annex-main-backdrop')).toBeNull();
    expect(rain.destroy).toHaveBeenCalledTimes(1);
    view.rerender(<MainBackdrop chat={false} />);
    expect(view.container.querySelector('.annex-main-backdrop')).not.toBeNull();
    expect(rain.mount).toHaveBeenCalledTimes(2);
  });
});
