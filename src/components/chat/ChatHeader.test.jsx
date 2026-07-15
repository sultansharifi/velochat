import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ChatHeader from './ChatHeader';

const oneToOne = {
  is_group: false,
  participant_names: ['Alice Smith', 'Bob Jones'],
  participant_emails: ['alice@example.com', 'bob@example.com'],
};

describe('ChatHeader', () => {
  it('shows the other participant name and online status for 1:1 chats', () => {
    render(<ChatHeader conversation={oneToOne} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('Bob Jones')).toBeInTheDocument();
    expect(screen.getByText('online')).toBeInTheDocument();
  });

  it('renders initials for the resolved name', () => {
    render(<ChatHeader conversation={oneToOne} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('BJ')).toBeInTheDocument();
  });

  it('shows group name and member count for group chats', () => {
    const group = {
      is_group: true,
      group_name: 'Team',
      participant_emails: ['a@x.com', 'b@x.com', 'c@x.com'],
    };
    render(<ChatHeader conversation={group} currentUserEmail="a@x.com" />);
    expect(screen.getByText('Team')).toBeInTheDocument();
    expect(screen.getByText('3 members')).toBeInTheDocument();
  });

  it('falls back to "Unknown" when no name resolves', () => {
    render(<ChatHeader conversation={{ is_group: false }} currentUserEmail="a@x.com" />);
    expect(screen.getByText('Unknown')).toBeInTheDocument();
  });

  it('invokes onBack, onVoiceCall and onVideoCall handlers', async () => {
    const onBack = vi.fn();
    const onVoiceCall = vi.fn();
    const onVideoCall = vi.fn();
    render(
      <ChatHeader
        conversation={oneToOne}
        currentUserEmail="alice@example.com"
        onBack={onBack}
        onVoiceCall={onVoiceCall}
        onVideoCall={onVideoCall}
      />
    );
    await userEvent.click(screen.getByLabelText('Go back'));
    await userEvent.click(screen.getByLabelText('Voice call'));
    await userEvent.click(screen.getByLabelText('Video call'));
    expect(onBack).toHaveBeenCalledTimes(1);
    expect(onVoiceCall).toHaveBeenCalledTimes(1);
    expect(onVideoCall).toHaveBeenCalledTimes(1);
  });
});
