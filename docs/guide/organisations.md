# Organisations

An organisation is an identity of kind `organisation`. It lists its members, people who each
prove membership with their own key, and it can remove them. Like every identity it holds no
personal data: its name is a pseudonym, never a legal name.

<figure class="diagram">
{{#include diagrams/organisations-and-directory.svg}}
<figcaption>From invite to organisation, members, tags and directory.</figcaption>
</figure>

## Registering an organisation

An organisation registers with an invite code. Any active identity can issue one on its account
page, under **Codes for registering an organisation**: up to five in any 30 days. A code works
once, within 14 days, and is shown only when it is issued. Nothing about a code is published.

![The page that issues codes for registering an organisation](images/screens/invite-codes-1280.png)

On the sign-up page, choose **An organisation** and type the code. See
[Registering and logging in](registering.md).

## Admins

Two logins administer an organisation: its own login, with a key bound to the organisation, and
any member it gives the admin role. Admins invite people, remove members and give or take the
admin role, each with their own key. The organisation's own login is how the first admin is
named. A member without the role has no powers.

An organisation always keeps someone who can administer it. While the organisation's own login
key is not valid (revoked, expired or lapsed), its only admin cannot be removed, lose the role or
leave: give another member the admin role first, or renew the organisation's key. While the
organisation's own key is valid, its own login can always administer it.

![An organisation admin page: invite form, pending invitations, members and roles](images/screens/organisation-admin-1280.png)

When the only admin tries to go without a valid organisation key, the page says what to do instead:

![The refusal when the only admin would leave an organisation without a valid key of its own](images/screens/organisation-last-admin-1280.png)

## Removing many members

An admin can remove up to 500 members at once from the **Members** page: choose a CSV file of
user_ids, one per line with an optional `user_id` header, or paste the user_ids. The preview
lists every member the batch would remove, and how many of them are admins; a file with a bad
line, a repeated user_id or someone who is not a member is refused as a whole, with each problem
listed. Confirming publishes one operation that names every removed member. The file itself is
not stored. An organisation can preview or confirm 20 batches a day.

![The form for removing many members from a CSV file](images/screens/organisation-batch-1280.png)

After the file is loaded, the preview lists every member and admin it would remove before anything is published:

![The preview of a batch, with Confirm](images/screens/organisation-batch-preview-1280.png)

## Inviting and accepting

An admin invites a person by user_id on the organisation's **Members** page. The invitation
stays private: it is not published, and it expires after 14 days. The person sees it under
**Organisation invitations** on their account page and accepts or declines it there.

![An invitation with Accept and Decline](images/screens/invitations-1280.png)

Accepting publishes the person's user_id in the organisation's member list. As with everything
published, it stays in the public history, also after the person is removed. See
[What you publish is permanent](permanence.md).

## Leaving an organisation

**Your organisations** on your account page lists the organisations that list you, each with
**Leave**. Leaving publishes an operation signed with your own key, after the permanence notice;
the organisation then no longer lists you. Your earlier membership stays in the public history.

![The organisations a person belongs to, with Leave](images/screens/organisations-mine-1280.png)

Leave opens a confirmation page that shows the permanence notice before the leave is published:

![Leaving an organisation, with the permanence notice](images/screens/organisation-leave-1280.png)

## When an organisation ends

When an organisation you belong to starts closing, or is parked, retired or disabled, your
account page names it and says what happened, for 30 days (the operator's
`SIGILLR_ORG_END_NOTICE_DAYS`). All dates are UTC.

![The account page naming an organisation that was parked](images/screens/account-org-ended-1280.png)

## Being removed

An admin records why a member is removed: removed, left the organisation, identity ended, or
removed for cause. For cause, the admin may also set the time (UTC) from which the organisation
stops vouching for the member's work, earlier than the removal but not before the member joined.
The reason and that time are public and stay in the registry's history. An organisation can also
designate up to four of its SSH signing keys as forge keys, from its admin page.

When an admin removes you, alone or in a batch, your account page names the organisation, the
reason and the date, and for cause the time from which it no longer vouches, for the same 30 days. It shows nothing once the organisation lists you again, and
nothing when you leave on your own.

![The account page with a removal notice](images/screens/account-removed-1280.png)

## What verifiers see

A lookup of a member's key or user_id lists the active organisations the identity belongs to,
and whether it is an admin. The organisation's public page, `/o/<user_id>`, lists its members.
Once a member is removed, lookups no longer report the membership.

A member whose own identity was disabled, retired or parked drops out of the member list and of
lookups, and comes back if the identity is active again. The page lists admins first, each
member with the date they joined, and narrows the list to those who joined in the last 30 days
or the last year. Its **Former members** section, also at `/v1/orgs/<user_id>/former-members`,
lists each membership that ended: the user_id, when it began and ended, and whether the member
left, was removed by an admin (with the reason), or their identity ended; for cause also the
time until which the organisation vouched. `/v1/orgs/<org>/members/<user_id>/spans` gives one
identity's memberships, from a mirror too. Nothing else about the member is shown.

An organisation can authorise members to sign on its behalf: see [Delegation](delegation.md).
An organisation can also prove that it controls a domain: see [Verify an organisation](verify-an-organisation.md).

![An organisation page listing its members](images/screens/organisation-1280.png)

A larger organisation's page also shows its admins first and the joins and endings of two years:

![An organisation page with admins first, member since, the joined filter and the timeline](images/screens/organisation-timeline-1280.png)

## Finding a member

The search box on an organisation's page finds members by the start of their user_id, or by the
start of words of their pseudonym, among current members, former members or both. A pseudonym
is matched only for an identity the directory lists, and is never shown in the results.

![The member search, with current and former members](images/screens/organisation-find-1280.png)

## Former members by year and month

`/o/<user_id>/former` shows the years in which memberships ended, then the months of a year, then
the memberships that ended in a month, 50 a page; each level can be narrowed by how the
memberships ended and to former admins. Each chart has a table of the same numbers behind it.
A month with fewer than 3 reads "fewer than 3".

![Former members by year](images/screens/organisation-former-years-1280.png)

Choosing a year opens its months, and a month opens to the memberships that ended in it:

![A month's former members](images/screens/organisation-former-month-1280.png)

## Membership over time

A person's public page shows their memberships of active organisations as spans over time; a
current membership is open-ended. The organisation's page shows the joins and endings of each
of the last 24 months.

![A person's memberships over time](images/screens/identity-memberships-1280.png)
