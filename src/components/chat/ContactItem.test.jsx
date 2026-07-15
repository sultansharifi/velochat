import { describe, it, expect, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import ContactItem from './ContactItem';

const baseConversation = {
  is_group: false,
  participant_names: ['Alice Smith', 'Bob Jones'],
  participant_emails: ['alice@example.com', 'bob@example.com'],
  last_message: 'Hey there',
  last_sender_email: 'bob@example.com',
  unread_count: 0,
};

describe('ContactItem', () => {
  it('shows the other participant name for a one-to-one conversation', () => {
    render(<ContactItem conversation={baseConversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('Bob Jones')).toBeInTheDocument();
    expect(screen.queryByText('Alice Smith')).not.toBeInTheDocument();
  });

  it('renders initials of the resolved name in the avatar', () => {
    render(<ContactItem conversation={baseConversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('BJ')).toBeInTheDocument();
  });

  it('falls back to a "?" when the name is missing', () => {
    const conversation = {
      ...baseConversation,
      participant_names: [],
      participant_emails: [],
    };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('U')).toBeInTheDocument(); // "Unknown" -> "U"
  });

  it('uses the group name and group photo for group conversations', () => {
    const conversation = {
      ...baseConversation,
      is_group: true,
      group_name: 'Weekend Crew',
      group_photo: 'https://example.com/photo.jpg',
    };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('Weekend Crew')).toBeInTheDocument();
    const img = screen.getByRole('img');
    expect(img).toHaveAttribute('src', 'https://example.com/photo.jpg');
  });

  it('shows the last message text', () => {
    render(<ContactItem conversation={baseConversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('Hey there')).toBeInTheDocument();
  });

  it('shows a placeholder when there are no messages', () => {
    const conversation = { ...baseConversation, last_message: '' };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('No messages yet')).toBeInTheDocument();
  });

  it('prefixes with "You:" when the last message is from the current user', () => {
    const conversation = { ...baseConversation, last_sender_email: 'alice@example.com' };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('You:')).toBeInTheDocument();
  });

  it('renders the unread count badge when there are unread messages', () => {
    const conversation = { ...baseConversation, unread_count: 3 };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('3')).toBeInTheDocument();
  });

  it('does not render an unread badge when there are none', () => {
    render(<ContactItem conversation={baseConversation} currentUserEmail="alice@example.com" />);
    expect(screen.queryByText('0')).not.toBeInTheDocument();
  });

  it('formats a "today" timestamp as HH:mm', () => {
    const today = new Date();
    today.setHours(14, 5, 0, 0);
    const conversation = { ...baseConversation, last_message_time: today.toISOString() };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText(/^\d{2}:\d{2}$/)).toBeInTheDocument();
  });

  it('formats a "yesterday" timestamp as the word Yesterday', () => {
    const yesterday = new Date();
    yesterday.setDate(yesterday.getDate() - 1);
    const conversation = { ...baseConversation, last_message_time: yesterday.toISOString() };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('Yesterday')).toBeInTheDocument();
  });

  it('formats older timestamps as dd/MM/yy', () => {
    const conversation = { ...baseConversation, last_message_time: '2020-01-02T10:00:00.000Z' };
    render(<ContactItem conversation={conversation} currentUserEmail="alice@example.com" />);
    expect(screen.getByText('02/01/20')).toBeInTheDocument();
  });

  it('calls onClick when the item is clicked', async () => {
    const onClick = vi.fn();
    render(<ContactItem conversation={baseConversation} currentUserEmail="alice@example.com" onClick={onClick} />);
    await userEvent.click(screen.getByRole('button'));
    expect(onClick).toHaveBeenCalledTimes(1);
  });
});
