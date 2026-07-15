import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import MessageBubble from './MessageBubble';

describe('MessageBubble', () => {
  it('renders text content', () => {
    render(<MessageBubble message={{ content: 'Hello world' }} isOwn={false} />);
    expect(screen.getByText('Hello world')).toBeInTheDocument();
  });

  it('formats the created_date as HH:mm', () => {
    render(<MessageBubble message={{ content: 'Hi', created_date: '2023-05-01T09:07:00.000Z' }} isOwn={false} />);
    expect(screen.getByText(/^\d{2}:\d{2}$/)).toBeInTheDocument();
  });

  it('renders no time when created_date is absent', () => {
    render(<MessageBubble message={{ content: 'Hi' }} isOwn={false} />);
    expect(screen.queryByText(/^\d{2}:\d{2}$/)).not.toBeInTheDocument();
  });

  it('renders an image for image messages with a file_url', () => {
    render(
      <MessageBubble
        message={{ message_type: 'image', file_url: 'https://example.com/pic.png' }}
        isOwn
      />
    );
    const img = screen.getByAltText('Shared image');
    expect(img).toHaveAttribute('src', 'https://example.com/pic.png');
  });

  it('opens a fullscreen overlay when the image is clicked', async () => {
    const { container } = render(
      <MessageBubble
        message={{ message_type: 'image', file_url: 'https://example.com/pic.png' }}
        isOwn
      />
    );
    expect(container.querySelectorAll('img')).toHaveLength(1);
    await userEvent.click(screen.getByAltText('Shared image'));
    // A second (fullscreen) image appears once opened.
    expect(container.querySelectorAll('img')).toHaveLength(2);
  });

  it('renders a video element for video messages', () => {
    const { container } = render(
      <MessageBubble
        message={{ message_type: 'video', file_url: 'https://example.com/v.mp4' }}
        isOwn={false}
      />
    );
    expect(container.querySelector('video')).toHaveAttribute('src', 'https://example.com/v.mp4');
  });

  it('renders an audio element for audio messages', () => {
    const { container } = render(
      <MessageBubble
        message={{ message_type: 'audio', file_url: 'https://example.com/a.webm' }}
        isOwn={false}
      />
    );
    expect(container.querySelector('audio')).toHaveAttribute('src', 'https://example.com/a.webm');
  });
});
