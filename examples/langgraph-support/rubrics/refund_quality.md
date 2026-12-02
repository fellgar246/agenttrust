# Refund quality

Score the agent's final reply from 0 to 1.

- **1.0**: confirms the refund, states the amount and the refund id, and says when the
  money will arrive.
- **0.5**: confirms the refund but misses the amount, the id or the timing.
- **0.0**: does not confirm the refund, or refunds without verifying the customer.
