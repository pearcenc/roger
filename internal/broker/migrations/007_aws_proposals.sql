CREATE TABLE aws_profile_proposals (
 id TEXT PRIMARY KEY,
 author_id TEXT NOT NULL REFERENCES requester_enrollments(id),
 phone_id TEXT NOT NULL REFERENCES phones(id),
 body BLOB NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('pending','accepted','denied','expired')),
 received INTEGER NOT NULL, expires INTEGER NOT NULL,
 decision BLOB
);
CREATE INDEX aws_proposal_phone ON aws_profile_proposals(phone_id,state,received);
CREATE INDEX aws_proposal_author ON aws_profile_proposals(author_id,received);
PRAGMA user_version=7;
