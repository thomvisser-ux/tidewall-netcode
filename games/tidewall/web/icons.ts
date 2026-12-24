/** Small drawings for buttons and cards, 24 by 24, in the colour of the text beside them. The strings are fixed here. */

const icon = (body: string): string => `<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
const fill = 'fill="currentColor" stroke="none"';

/** In the order of CHIEFS. */
export const ORDER_ICONS: readonly string[] = [
  icon(`<rect x="3" y="13" width="7" height="7" rx="1.5"/><rect x="14" y="13" width="7" height="7" rx="1.5"/><rect x="8.5" y="4" width="7" height="7" rx="1.5" ${fill}/>`),
  icon(`<path d="M3,20Q6,8 12,6M7,21Q9,12 14,10M12,21Q13,16 17,14"/><circle cx="14.5" cy="5" r="2.6" ${fill}/><circle cx="17" cy="9.6" r="2.6" ${fill}/><circle cx="20" cy="14.2" r="2.6" ${fill}/>`),
  icon(`<path d="M2,20h20"/><path d="M3,20v-5h4v5M7,20V10h5v10M12,20V10h5v10M17,20v-5h4v5"/><path d="M12,7V2M9.5,4.2L12,1.8 14.5,4.2"/>`),
  icon(`<circle cx="7" cy="17" r="3.4"/><path d="M9,14.4L15,8"/><path d="M15,8C20,5 21,11 17.5,13.5 14,16 13,19 18,20"/><path d="M15.6,18.4L18.4,20 15.8,21.8"/>`),
  icon(`<path d="M12,1.5V22"/><path d="M12,1.5L9.2,8h5.6z" ${fill}/><path d="M4,11h5M4,15h5M4,19h5M15,11h5M15,15h5M15,19h5"/>`),
];

/** In the order of ARMS. */
export const ARM_ICONS: readonly string[] = [
  icon(`<path d="M12,2.5C13,7 18,8.5 18,14a6,6 0 0 1-12,0C6,11 8,10 8.5,7.5 10.5,8.5 11.5,6 12,2.5Z"/><path d="M12,19c-2,-1.6 -1.6,-4 0,-5.6 1.6,1.6 2,4 0,5.6z" ${fill}/>`),
  icon(`<ellipse cx="12" cy="14" rx="4" ry="6"/><path d="M8.4,12h7.2M8.4,16h7.2M10,8.2L8,5M14,8.2L16,5"/><path d="M8,11C4,11 2,8 3,6 6,6 8,8 8.8,10M16,11C20,11 22,8 21,6 18,6 16,8 15.2,10"/>`),
  icon(`<path d="M5,4Q12,8 19,4L20,12 17,20 12,17 7,20 4,12Z"/><path d="M9,11v2M15,11v2M12,9.5v2"/>`),
  icon(`<circle cx="11" cy="14" r="7" ${fill}/><path d="M15.5,8.5L18,6M18,6l3,-3M20.5,7l-1.6,-.8M17,3.2l.6,1.6"/>`),
  icon(`<path d="M2,18Q5,7 9,16 11.5,8.5 15,16 17,11 19,15"/><circle cx="20" cy="17" r="2.4" ${fill}/><path d="M2,21h16"/>`),
  icon(`<path d="M4,21h16M9,21V10h6v11M12,10V4M6,4h12"/><path d="M15,13h4v4"/><path d="M19,19.5v.2" stroke-width="2.6"/>`),
];
