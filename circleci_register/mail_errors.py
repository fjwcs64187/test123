"""Mailbox related errors."""


class MailboxError(Exception):
    pass


class MailboxTimeoutError(MailboxError):
    pass


class MailboxCancelled(MailboxError):
    pass