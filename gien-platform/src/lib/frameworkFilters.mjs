const FRAMEWORK_FAMILIES = new Set([
  'ai',
  'financial',
  'operational',
  'privacy',
  'fictional',
]);

/**
 * Filter the simulated framework catalogue by family.
 * Status is not a filter dimension because every bundled framework row
 * is a fixture and cannot establish compliance or assessment outcomes.
 */
export function filterFrameworkFixtures(frameworks, family = 'all') {
  if (!Array.isArray(frameworks)) {
    throw new TypeError('frameworks must be an array');
  }
  if (family !== 'all' && !FRAMEWORK_FAMILIES.has(family)) {
    throw new RangeError('family must be all or a supported framework family');
  }

  return frameworks.filter((framework) =>
    family === 'all' || framework.family === family
  );
}
