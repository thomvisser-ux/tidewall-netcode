/** What a match can be, in the rules' order. `option` is its name on the command line. */
export const MODES = [
  { name: 'Full Moon', option: 'moon', about: 'From the Bronze Age to the Age of Dikes, and the points grow with the moon.' },
  { name: 'Age of Dikes', option: 'dikes', about: 'Stone dikes and mortars, all match.' },
  { name: 'Bronze Age', option: 'bronze', about: 'Fire runs along wooden walls, but never across a corner.' },
] as const;

/** The ages, in the rules' order. */
export const ERAS = [
  { name: 'Age of Dikes', engine: 'mortar', wall: 'dike' },
  { name: 'Bronze Age', engine: 'sling', wall: 'palisade' },
] as const;

/** Every weapon, in the rules' order. `era`: whose it is. `does` completes "It ..."; `use` completes "Q: ...". `phase`: when it can be used. */
export const ARMS = [
  { name: 'Fire pot', era: 1, does: 'sets timber alight, and the fire spreads until the tide moves', use: 'throw the fire pot', phase: 2 },
  { name: 'Hornets', era: 1, does: 'drives off every crew within three cells', use: 'throw the nest', phase: 2 },
  { name: 'Wet hides', era: 1, does: 'puts out fires and keeps your walls whole within three cells for five seconds', use: 'hang the hides over your own walls', phase: 2 },
  { name: 'Heavy shell', era: 0, does: 'breaks three by three and leaves a crater nobody can build on', use: 'fire the heavy shell', phase: 2 },
  { name: 'Skipping shot', era: 0, does: 'skips on from wall to wall, up to five of them', use: 'fire the skipping shot', phase: 2 },
  { name: 'Pump', era: 0, does: 'keeps the tide off your own ground for five seconds', use: 'start the pump on your own ground', phase: 3 },
] as const;

/**
 * Who can hold a seat nobody is sitting at. The first is the bot inside the rules; the rest play a player's controls.
 * `says`: at most eight words, spoken when nothing is in the air.
 */
export const PERSONAS = [
  { name: 'Bricklayer', style: 'mends the same rings all match', says: { begin: 'One, two... mind your fingers.', order: 'Small gap. Small stone.', veteran: 'Forty years. Now watch.', good: 'Straight. Level. Dry.', bad: 'Good wall. Wrong place.', won: 'Told you. Count twice.', lost: 'I will want those stones back.' } },
  { name: 'Dredge', style: 'walls in all the ground it can, then doubles the walls outside', says: { begin: 'It will all be sand one day.', order: 'More stone, then. For now.', veteran: 'I have drowned before. Dull.', good: 'Dry. It will not last.', bad: 'The sea was here first.', won: 'We won. The sea does not mind.', lost: 'As I said. Sand.' } },
  { name: 'Cinder', style: 'keeps small forts and never stops firing', says: { begin: 'Is that lit? Good.', order: 'Was that six? Do it again.', veteran: 'Oh, I have ideas now.', good: 'Ha! Still smoking!', bad: 'Wet. I hate wet.', won: 'Bigger! Next time, bigger!', lost: 'Fine. But it was loud.' } },
  { name: 'Magpie', style: 'silences your crews, then opens your walls', says: { begin: 'What a lovely lantern. Yours?', order: 'Do excuse the noise.', veteran: 'I believe this medal was yours.', good: 'How kind of you to share.', bad: 'I had plenty of lanterns anyway.', won: 'I shall treasure it. All of it.', lost: 'Do check your pockets.' } },
  { name: 'Heron', style: 'goes for the leader, and keeps its one shot for late', says: { begin: '...', order: 'There.', veteran: 'Third post from the left.', good: 'Patience.', bad: 'Noted.', won: 'Yes.', lost: 'Next tide.' } },
] as const;

/**
 * Whose orders a player gives under the moon, in the rules' order. `persona`: whose face in PERSONAS. `use`
 * completes "C: ...". `when`: the moment it can be given, for a button that is waiting for it. `forms`: a veteran's two.
 */
export const CHIEFS = [
  { persona: 0, name: 'Bricklayer', temper: 'A stout mason who counts under her breath.', order: 'Loose stones', does: 'Four single stones, on top of your blocks. A click lays one where your block does not fit, even in water.', use: 'four single stones', when: 'for building', beaten: 'Many wide breaches at once', forms: [{ name: 'Six stones', does: 'six instead of four' }, { name: 'Crater stones', does: 'four that also fill craters' }] },
  { persona: 2, name: 'Cinder', temper: 'Small, singed, delighted.', order: 'Volley', does: 'Up to six engines each throw one extra stone into a three by two spot.', use: 'a volley where you point; right-click turns it', when: 'in the barrage', beaten: 'Hornets just before it, hides over the spot', forms: [{ name: 'Embers', does: 'the stones set timber alight' }, { name: 'Long line', does: 'they land six in a line' }] },
  { persona: 1, name: 'Dredge', temper: 'A gloomy giant who expects the sea to win.', order: 'Stone bank', does: 'Five cells of stone rise in a line on your own ground, at any time, even under fire or under water.', use: 'a bank of stone where you point; right-click turns it', when: 'any time', beaten: 'Baiting it out, then shelling elsewhere', forms: [{ name: 'Long bank', does: 'seven cells instead of five' }, { name: 'Crater bank', does: 'five that also fill craters' }] },
  { persona: 3, name: 'Magpie', temper: 'Polite, and wearing something of yours.', order: 'Turncoats', does: 'Up to four loaded enemy engines within three cells fire at their own nearest walls.', use: 'turn the loaded engines round where you point', when: 'in the barrage', beaten: 'Firing early, spreading engines out', forms: [{ name: 'Long reach', does: 'engines within five cells, not three' }, { name: 'Runaways', does: 'their crews also run off for three and a half seconds' }] },
  { persona: 4, name: 'Heron', temper: 'Silent, patient, usually right.', order: 'Cold light', does: 'After a second of cold light, one shot opens three cells in a line, through hides too. Also as the tide turns, until the water moves.', use: 'one shot through three cells where you point; right-click turns it', when: 'barrage, early tide', beaten: 'Seeing the light, and keeping one stone ready', forms: [{ name: 'Deep', does: 'five cells instead of three' }, { name: 'Pit', does: 'the middle one becomes a crater' }] },
] as const;
