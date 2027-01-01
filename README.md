# CargoLock Escrow

Smart contract that holds delivery payments until the rules are met.
Built at GlitchCon, March 2026. I wrote the contract, my teammate built the app.
Uploaded and improved in January 2027.

## How it works

Seller creates order → buyer pays → driver assigned → proof uploaded → payment released

## Improvements over the hackathon version

- Buyer pays the exact product price
- Correct refunds
- Automatic 10% late penalty
- Timeouts so funds don't get stuck
- Working dispute voting

## Limitations

- Admin is trusted to pick drivers and verifiers
- GPS and proof are not checked on-chain
- Not audited

## Tech

Solidity 0.8.20, OpenZeppelin
