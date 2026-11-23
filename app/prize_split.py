"""
How the day's prize pool is shared between winners.

Winners are everyone who picked the winning number, ranked by WHO PICKED IT FIRST
(earliest submitted_at). The payout pool is prize_pool x WINNER_SHARE_PERCENT.

* More than 10 winners: ranks 1-10 get the fixed TOP_TIERS percentages (96% in total) and
  every winner from rank 11 down shares the remaining 4% equally.
* 10 or fewer winners: the same 25:20:15:... ratio is applied to the actual winners only, so
  the WHOLE pool is always paid (1 winner gets 100%, 2 winners get 25/45 and 20/45, ...).

Amounts are rounded down to the paisa; the few paise of rounding left over go to rank 1, so
the amounts always add up to exactly the payout pool.
"""
from decimal import ROUND_DOWN, Decimal

TOP_TIERS = (25, 20, 15, 10, 8, 7, 5, 2, 2, 2)   # % of the pool for ranks 1..10
PAISA = Decimal('0.01')


def split_prize(pool, winners: int) -> list[Decimal]:
    """Amount for rank 1..winners (list index 0 = rank 1)."""
    pool = Decimal(str(pool)).quantize(PAISA, rounding=ROUND_DOWN)
    if winners <= 0 or pool <= 0:
        return [Decimal('0.00')] * max(winners, 0)

    if winners <= len(TOP_TIERS):
        weights = TOP_TIERS[:winners]
        total_w = Decimal(sum(weights))
        amounts = [(pool * w / total_w).quantize(PAISA, rounding=ROUND_DOWN) for w in weights]
    else:
        amounts = [(pool * w / 100).quantize(PAISA, rounding=ROUND_DOWN) for w in TOP_TIERS]
        rest = winners - len(TOP_TIERS)
        rest_pool = pool - sum(amounts)
        each = (rest_pool / rest).quantize(PAISA, rounding=ROUND_DOWN)
        amounts += [each] * rest

    amounts[0] += pool - sum(amounts)  # rounding dust to 1st place
    return amounts


def tiers_payload():
    """For the app's 'How results work' screen."""
    return {'top': list(TOP_TIERS), 'rest_percent': 100 - sum(TOP_TIERS)}
