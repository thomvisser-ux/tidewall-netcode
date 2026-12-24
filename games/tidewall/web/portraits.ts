/**
 * The commanders' faces, 100 by 100, drawn as SVG. The page shows one of the parts `glad` and `sour` by the
 * card's mood, and `medal` for a veteran. The strings are fixed here: nothing from a match goes into them.
 */

const frame = (sky: string, body: string): string =>
  `<svg viewBox="0 0 100 100" aria-hidden="true"><rect width="100" height="100" fill="${sky}"/><circle cx="76" cy="22" r="13" fill="#f4e9c4" opacity=".16"/>${body}<rect class="shade" width="100" height="100" fill="#081016" opacity=".12"/></svg>`;
const eyes = (x1: number, x2: number, y: number, r: number, iris: string): string =>
  [x1, x2].map((x) => `<ellipse cx="${x}" cy="${y}" rx="${r * 1.35}" ry="${r}" fill="#f6efe0"/><circle cx="${x}" cy="${y}" r="${r * 0.72}" fill="${iris}"/><circle cx="${x + r * 0.25}" cy="${y - r * 0.3}" r="${r * 0.22}" fill="#fff"/>`).join('');
const line = (d: string, colour: string, width: number, more = ''): string => `<path d="${d}" fill="none" stroke="${colour}" stroke-width="${width}" stroke-linecap="round" stroke-linejoin="round" ${more}/>`;
const mouths = (glad: string, sour: string, colour: string): string => `${line(glad, colour, 2.4, 'class="glad"')}${line(sour, colour, 2.4, 'class="sour"')}`;
const medal = (x: number, y: number): string => `<g class="medal"><path d="M${x - 4},${y - 11}h8l-2,9h-4z" fill="#b5483a"/><circle cx="${x}" cy="${y + 2}" r="5.5" fill="#f0c65a" stroke="#8a6420"/><circle cx="${x}" cy="${y + 2}" r="2.6" fill="#fff3c2"/></g>`;

/** In the order of PERSONAS. */
export const PORTRAITS: readonly string[] = [
  // Bricklayer: broad, dusty, a scarf over grey hair and a trowel at the shoulder.
  frame('#3b4a4d', `
    <path d="M4,100C6,76 24,69 50,69S94,76 96,100Z" fill="#7d5a3c"/><path d="M33,70L50,86 67,70 62,100H38Z" fill="#d8c9a8"/>
    <path d="M27,34C20,52 23,70 29,76L35,60Z" fill="#a9a59a"/><path d="M73,34C80,52 77,70 71,76L65,60Z" fill="#a9a59a"/>
    <path d="M28,40C28,22 38,16 50,16S72,22 72,40C73,60 63,75 50,75S27,60 28,40Z" fill="#d39a73"/>
    <path d="M25,37C24,17 38,9 51,9S77,17 75,37C62,28 38,28 25,37Z" fill="#a8452f"/><path d="M27,34C40,26 60,26 73,34" fill="none" stroke="#dc7a55" stroke-width="2"/>
    <path d="M73,32l13,3-9,6z" fill="#a8452f"/>
    ${eyes(40, 60, 44, 3.4, '#4d6670')}${line('M33,38L46,38.5M54,38.5L67,38', '#8b857a', 3.4)}
    <path d="M50,45C54,52 56,56 50,57S46,54 48,52" fill="#c08259"/><circle cx="35" cy="55" r="5" fill="#c97353" opacity=".5"/><circle cx="65" cy="55" r="5" fill="#c97353" opacity=".5"/>
    ${mouths('M41,63Q50,69 59,63', 'M42,66Q50,61 58,66', '#6b3524')}
    <path d="M82,62l12-14 4,18z" fill="#c9d2d3" stroke="#66747a"/><path d="M85,64l-7,17" stroke="#6b4527" stroke-width="5" stroke-linecap="round"/>${medal(27, 88)}`),
  // Dredge: a giant in oilskins, with the sea still running off the beard.
  frame('#24404a', `
    <path d="M0,100C2,70 20,62 50,62S98,70 100,100Z" fill="#c49a37"/><path d="M50,66V100" stroke="#8d6b20" stroke-width="3"/>
    <path d="M25,38C25,20 36,14 50,14S75,20 75,38C77,62 66,74 50,74S23,62 25,38Z" fill="#b98e74"/>
    <path d="M24,50C26,58 38,57 50,57S74,58 76,50C82,82 64,94 50,94S18,82 24,50Z" fill="#4c5a55"/>${line('M34,66Q33,78 38,86M50,68V90M66,66Q67,78 62,86', '#6d7d76', 2)}
    <path d="M10,38C22,30 28,6 50,6S78,30 90,38C70,34 30,34 10,38Z" fill="#dbb14a"/><path d="M10,38C30,33 70,33 90,38 70,40 30,40 10,38Z" fill="#96742a"/>
    ${eyes(40, 60, 46, 2.8, '#5a7f8a')}${line('M33,43L46,40M54,40L67,43', '#3f4a46', 3.2)}<path d="M50,45C55,53 56,57 50,58S45,56 47,53" fill="#a07055"/>
    ${mouths('M43,65Q50,68 57,65', 'M42,68Q50,62 58,68', '#241a17')}<path d="M72,80q4,7 0,9t0-9" fill="#8fd0dc"/><path d="M30,84q3,6 0,8t0-8" fill="#8fd0dc"/>${medal(80, 86)}`),
  // Cinder: small, singed and delighted, goggles up, hair still smoking.
  frame('#4a2f2c', `
    <path d="M14,100C16,82 32,77 50,77S84,82 86,100Z" fill="#54433c"/><path d="M36,78L50,90 64,78" fill="none" stroke="#e07a34" stroke-width="5"/>
    <path d="M24,48L15,33 27,34 22,16 37,24 42,7 52,21 63,8 65,24 80,17 74,34 86,34 76,48Z" fill="#3a2320"/>
    <path d="M22,16l5,8 5,-1zM42,7l1,10 5,0zM63,8l-4,10 5,2zM80,17l-7,7 3,3z" fill="#ff9a3d"/><path d="M42,7l1.6,5 2,0zM63,8l-2,5 2.6,1z" fill="#ffe08a"/>
    <path d="M28,46C28,31 38,26 50,26S72,31 72,46C72,66 62,79 50,79S28,66 28,46Z" fill="#e0aa84"/>
    <path d="M26,36H74" stroke="#2c1d1a" stroke-width="5"/><circle cx="40" cy="34" r="8" fill="#a5702e"/><circle cx="60" cy="34" r="8" fill="#a5702e"/><circle cx="40" cy="34" r="5.6" fill="#ffc774"/><circle cx="60" cy="34" r="5.6" fill="#ffc774"/><path d="M36.5,33l4,-3.5M56.5,33l4,-3.5" stroke="#fff6d8" stroke-width="1.6"/>
    ${eyes(40, 60, 52, 4, '#8c4a1f')}${line('M34,46Q40,43 45,46M55,46Q60,43 66,46', '#3a2320', 2.2)}<path d="M50,54l3,6h-5z" fill="#c98b66"/>
    <path class="glad" d="M38,65Q50,68 62,65 60,75 50,75T38,65Z" fill="#5a1f1a"/><path class="glad" d="M40,66.4Q50,69 60,66.4L59,69.4Q50,71 41,69.4Z" fill="#fff4e2"/>${line('M42,70Q50,65 58,70', '#5a1f1a', 2.4, 'class="sour"')}
    <path d="M62,57q7,-1 8,4 -5,3 -9,0z" fill="#241815" opacity=".55"/><path d="M31,63q4,-3 7,1 -4,3 -7,-1z" fill="#241815" opacity=".5"/>${medal(27, 92)}`),
  // Magpie: polite, black and white, and wearing something of yours.
  frame('#34384c', `
    <path d="M6,100C8,76 28,70 50,70S92,76 94,100Z" fill="#17191f"/><path d="M36,70L50,98 64,70Z" fill="#eef0ee"/><path d="M44,76l6,5 6,-5 -1,9 -5,-3 -5,3z" fill="#4f79c4"/>
    <path d="M30,42C30,26 38,20 50,20S70,26 70,42C70,60 62,74 50,74S30,60 30,42Z" fill="#c79a7b"/>
    <path d="M27,46C22,20 40,10 54,13 72,14 78,30 73,47 70,34 62,28 48,30 38,31 31,36 27,46Z" fill="#15171d"/><path d="M54,13C66,16 70,24 71,34 64,27 58,26 52,28Z" fill="#eef0ee"/><path d="M30,30q10,-13 22,-13" stroke="#3f63a8" stroke-width="2.4" fill="none"/>
    ${eyes(41, 59, 45, 3, '#2b3a2f')}${line('M35,40Q41,36 46,39M54,38Q60,34 65,38', '#15171d', 2)}<path d="M50,46L54,57 48,57Z" fill="#a97c5f"/>
    ${mouths('M42,63Q52,68 59,61', 'M43,65Q50,62 57,65', '#6b2f2a')}
    <circle cx="71" cy="56" r="3.4" fill="none" stroke="#f0c65a" stroke-width="1.8"/><path d="M71,60l2.6,4 -2.6,4 -2.6,-4z" fill="#8fe3ea"/><circle cx="26" cy="82" r="3" fill="#f0c65a"/><circle cx="31" cy="89" r="2.4" fill="#e9e9e4"/><circle cx="22" cy="91" r="2.2" fill="#e08a5a"/>${medal(78, 84)}`),
  // Heron: narrow, hooded, still.
  frame('#2c3f4f', `
    <path d="M12,100C14,74 32,66 50,66S86,74 88,100Z" fill="#5d7484"/>
    <path d="M22,78C18,36 32,8 52,8S84,36 78,78C70,88 30,88 22,78Z" fill="#7d95a3"/><path d="M30,74C26,40 36,20 51,20S75,40 70,74C64,84 36,84 30,74Z" fill="#22313c"/>
    <path d="M34,46C34,32 41,26 50,26S66,32 66,46C66,64 59,80 50,80S34,64 34,46Z" fill="#c8a78f"/>
    ${eyes(42.5, 57.5, 45, 2.7, '#d8b13a')}${line('M37,41L46,41M54,41L63,41', '#dfe5e6', 2)}<path d="M50,42C53,55 55,63 50,65S46,62 48,56" fill="#ad8a72"/>
    ${mouths('M45,71Q50,73 55,71', 'M45,72Q50,70 55,72', '#5e3a30')}<path d="M62,14C74,6 88,8 95,4 90,16 78,20 66,20Z" fill="#c9d6db"/><path d="M66,17C76,13 84,11 92,7" stroke="#8198a5" stroke-width="1.4" fill="none"/>${medal(27, 90)}`),
];
