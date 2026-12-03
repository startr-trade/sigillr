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

![An organisation admin page: invite form, pending invitations, members and roles](images/screens/organisation-admin-1280.png)

## Inviting and accepting

An admin invites a person by user_id on the organisation's **Members** page. The invitation
stays private: it is not published, and it expires after 14 days. The person sees it under
**Organisation invitations** on their account page and accepts or declines it there.

![An invitation with Accept and Decline](images/screens/invitations-1280.png)

Accepting publishes the person's user_id in the organisation's member list. As with everything
published, it stays in the public history, also after the person is removed. See
[What you publish is permanent](permanence.md).

## What verifiers see

A lookup of a member's key or user_id lists the active organisations the identity belongs to,
and whether it is an admin. The organisation's public page, `/o/<user_id>`, lists its members.
Once a member is removed, lookups no longer report the membership.

An organisation can authorise members to sign on its behalf: see [Delegation](delegation.md).

![An organisation page listing its members](images/screens/organisation-1280.png)
