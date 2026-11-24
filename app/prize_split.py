"""
How the day's prize pool is shared between winners.

Winners are everyone who picked the winning number, ranked by WHO PICKED IT FIRST
(earliest submitted_at). The payout pool is prize_pool x WINNER_SHARE_PERCENT.

* More than EQUAL_ABOVE (50) winners: the whole pool is shared equally between all of them.
* 12 to 50 winners: ranks 1-10 get the fixed TOP_TIERS percentages (96% in total) and
  every winner from rank 11 down shares the remaining 4% equally.
* 11 or fewer winners: the same 25:20:15:... ratio is applied to the actual winners only, so
  the WHOLE pool is always paid (1 winner gets 100%, 2 winners get 25/45 and 20/45, ...).
  The 11th counts as 2%, like ranks 8-10: the whole 4% would be more than theirs.

A later rank never gets more than an earlier one.

Nobody wins 0: if the 4% is too little for 1 paisa each, every winner from rank 11 down gets
1 paisa and the top 10 share what is left in the usual ratio. Only a pool with fewer paise than
winners can't pay everyone; then the earliest picks get 1 paisa each and the others get 0
(Result.calculate_winners does not record those as winners).

Amounts are rounded down to the paisa and always add up to exactly the payout pool. The paise left
over by rounding go to rank 1; in an equal split they go to the earliest picks, 1 paisa each.
"""
from decimal import ROUND_DOWN, Decimal

TOP_TIERS = (25, 20, 15, 10, 8, 7, 5, 2, 2, 2)   # % of the pool for ranks 1..10
REST_PERCENT = 100 - sum(TOP_TIERS)               # % shared equally by rank 11 and below
EQUAL_ABOVE = 50                                  # with more winners than this, everyone gets the same
PAISA = Decimal('0.01')


def split_prize(pool, winners: int) -> list[Decimal]:
    """Amount for rank 1..winners (list index 0 = rank 1)."""
    pool = Decimal(str(pool)).quantize(PAISA, rounding=ROUND_DOWN)
    if winners <= 0 or pool <= 0:
        return [Decimal('0.00')] * max(winners, 0)

    paise = int(pool / PAISA)
    if winners > EQUAL_ABOVE or paise < winners:
        each, extra = divmod(paise, winners)
        return [(each + 1) * PAISA] * extra + [each * PAISA] * (winners - extra)

    top = TOP_TIERS[:winners]
    rest = winners - len(top)
    rest_w = min(REST_PERCENT, TOP_TIERS[-1] * rest)  # never more per person than the last top tier
    total_w = sum(top) + rest_w

    each = paise * rest_w // (total_w * rest) if rest else 0
    if rest and not each:
        each = 1
        amounts = [(paise - rest) * w // sum(top) for w in top]
    else:
        amounts = [paise * w // total_w for w in top]

    amounts = [max(a, 1) for a in amounts]
    dust = paise - sum(amounts) - each * rest
    amounts[0] += max(dust, 0)         # rounding dust to 1st place
    for _ in range(-dust):             # tiny pools: the 1 paisa minimums overshot, take them back
        last = max(i for i, a in enumerate(amounts) if a > 1)
        amounts[last] -= 1
    return [a * PAISA for a in amounts] + [each * PAISA] * rest


def tiers_payload():
    """For the app's 'How results work' screen."""
    return {'top': list(TOP_TIERS), 'rest_percent': REST_PERCENT, 'equal_above': EQUAL_ABOVE}
