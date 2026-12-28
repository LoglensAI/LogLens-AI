#!/usr/bin/env bash
# Writes two public pages, each of them an issue: the reviews, and the board of suggestions and offers to contribute.
# The board is made only when there is something to show. No page shows how many reviews there are.
# Needs gh, GH_TOKEN with the right to write issues, and GH_REPO.
set -euo pipefail

web="https://github.com/$GH_REPO"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

while IFS='|' read -r name color text; do
  gh label create "$name" --color "$color" --description "$text" --force >/dev/null
done <<'EOF'
review|0E8A16|A review by a user
from-website|C2E0C6|Written on loglensai.com; email may be unverified
published|1D76DB|Eligible for public listing on the review page and website
off-topic|EEEEEE|Not shown: it is not about using LogLens
private-data|EEEEEE|Not shown: it holds private data
insult|EEEEEE|Not shown: it insults somebody
spam|EEEEEE|Not shown: advertising or nonsense
invalid|EEEEEE|Not eligible for the public review listing
contribution|5319E7|Somebody offers to contribute
premium|FBCA04|A question about a paid plan
planned|C5DEF5|We will do it
in progress|BFD4F2|Somebody works on it
reviews-page|FFFFFF|The review page itself
community-board|FFFFFF|The board itself
EOF

list() { gh issue list --state all --limit 1000 --label "$1" --json number,title,state,stateReason,labels,reactionGroups,body,author,createdAt; }

# Titles and texts come from anybody: take out what Markdown, HTML or a mention could use.
# shellcheck disable=SC2016 # these are names of jq, not of the shell
rules='def clean($n): gsub("&lt;"; "<") | gsub("&gt;"; ">") | gsub("&amp;"; "&") | gsub("[^\\p{L}\\p{M}\\p{N} .,;:!?/+%&()=\u0027\"\u2019\u201c\u201d-]"; " ") | gsub("https?:|www\\."; " "; "i") | gsub("//+"; "/") | gsub("  +"; " ") | sub("^ +"; "") | if length > $n then .[0:$n] + " …" else . end;
def has($l): any(.labels[]; .name == $l);
def votes: ([.reactionGroups[]? | select(.content == "THUMBS_UP") | .users.totalCount] | add) // 0;
def part($name): ("\n" + ((.body // "") | gsub("\r"; "")) | split("\n### ") | map(select(startswith($name))) | .[0] // "") | sub("^[^\n]*\n?"; "") | sub("^\\s+"; "") | sub("\\s+$"; "") | if . == "_No response_" then "" else . end;
def reason: if has("spam") then "advertising or nonsense" elif has("off-topic") then "not about using LogLens" elif has("private-data") then "it holds private data" elif has("insult") then "it insults somebody" elif has("duplicate") then "the same person wrote it twice" elif has("review") and has("invalid") then "not eligible for listing" elif has("review") and .state == "CLOSED" then "review closed" else null end;'

# save LABEL TITLE FILE: writes FILE into the open issue with this label, or makes it.
save() {
  local number url
  number=$(gh issue list --state open --label "$1" --json number --jq '.[0].number // empty')
  if [ -n "$number" ]; then
    gh issue edit "$number" --body-file "$3" >/dev/null
  else
    url=$(gh issue create --title "$2" --label "$1" --body-file "$3")
    gh issue pin "$url" || true
    gh issue lock "$url" || true
  fi
}

# ---------- the reviews ----------
list review >"$work/reviews.json"
{
  if jq -e "$rules"'any(.[]; has("published") and reason == null)' "$work/reviews.json" >/dev/null; then
    echo "What people say who use LogLens. Good and bad, in their own words, each with a link to the original."
  else
    echo "Did you use LogLens? Tell others how it went, good or bad. Reviews appear on this page in your own words, each with a link to the original."
  fi
  echo
  echo "**[Write a review with your email address]($([ "$GH_REPO" = LoglensAI/LogLens-AI ] && echo https://loglensai.com/reviews || echo "$web"))**, no GitHub account needed, or **[write it here]($web/issues/new?template=review.yml)**."
  jq -r --arg web "$web" "$rules"'
    def shown: has("published") and reason == null;
    (map(select(shown)) | sort_by(-.number) | .[0:60][] |
      "", "---", "",
      "**\(((part("Your rating") | capture("^\\s*(?<n>10|[1-9])\\b") | .n) // "–")) / 10** · \((part("Who are you") | clean(120)) as $who | if $who != "" then $who elif has("from-website") then "no name given" else .author.login end) · \(.createdAt[0:10])", "",
      "> \(part("What did you use it for") | clean(1500))", "",
      "[The original](\($web)/issues/\(.number)) · \(if has("from-website") then "written on loglensai.com; email may be unverified" else "written with the GitHub account \(.author.login)" end)"),
    (map(select((has("published") | not) and reason == null)) | if length > 0 then "", "---", "", "**Waiting to be read:** " + (sort_by(-.number) | map("[#\(.number)](\($web)/issues/\(.number))") | join(", ")) else empty end),
    (map(select(reason != null)) | if length > 0 then "", "---", "", "**Not shown, and why:** " + (sort_by(-.number) | map("[#\(.number)](\($web)/issues/\(.number)) \(reason)") | join(", ")) else empty end)' "$work/reviews.json"
  echo
  echo "---"
  echo
  echo "New website reviews publish after validation and consent without email confirmation; GitHub synchronization may take a moment. Native GitHub reviews are public issues and appear here after moderation. Ratings do not determine eligibility. We do not pay for reviews or present affiliated feedback as independent customer evidence: [how reviews work]($web/blob/main/REVIEWS.md). A workflow writes this page."
} >"$work/reviews.md"
save reviews-page "Reviews of LogLens" "$work/reviews.md"

# ---------- the board, once there is something on it ----------
list enhancement | jq "$rules"'map(select(reason == null and (has("invalid") | not)))' >"$work/suggestions.json"
list contribution | jq "$rules"'map(select(reason == null and (has("invalid") | not)))' >"$work/offers.json"
if [ "$(jq -s 'add | length' "$work/suggestions.json" "$work/offers.json")" -gt 0 ]; then
  {
    echo "What users have suggested and offered, and what became of it. A workflow writes this page after every change."
    echo
    echo "[Suggest something]($web/issues/new?template=feature_request.yml) · [Offer to contribute]($web/issues/new?template=contribution.yml) · [Report a problem]($web/issues/new?template=bug_report.yml)"
    jq -r "$rules"'if length == 0 then empty else "", "## Suggestions", "", "| Suggestion | State | Votes |", "|---|---|---:|", (sort_by(-votes, -.number)[] | "| #\(.number) \(.title | clean(110)) | \(if .state == "CLOSED" then (if .stateReason == "NOT_PLANNED" then "not planned" else "done" end) elif has("in progress") then "in progress" elif has("planned") then "planned" else "new" end) | \(votes) |") end' "$work/suggestions.json"
    jq -r "$rules"'if length == 0 then empty else "", "## Offers to contribute", "", (sort_by(-.number)[] | "- #\(.number) \(.title | clean(110))") end' "$work/offers.json"
  } >"$work/board.md"
  save community-board "Community board: suggestions and contributions" "$work/board.md"
fi
