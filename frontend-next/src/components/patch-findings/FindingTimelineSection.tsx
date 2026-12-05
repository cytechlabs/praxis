/** When Praxis itself first saw the finding and the fix for it. */
import React from 'react';
import { type Finding } from '@/services/patchFindingService';
import { Moment, Row } from './FindingDetailRows';

type Timeline = Finding['timeline'];

const FixRows: React.FC<{ timeline: Timeline }> = ({ timeline }) => (
  <>
    <Row label="Fix first observed available (host and CVE)">
      <Moment moment={timeline.fix_first_available} />
      {timeline.fix_first_available.version
        ? `: ${timeline.fix_first_available.version}`
        : ''}
      {timeline.fix_first_available.package
        ? ` (${timeline.fix_first_available.package})`
        : ''}
    </Row>
    <Row label="Fix first observed for this package">
      <Moment moment={timeline.package.fix_first_available} />
      {timeline.package.fix_first_available.version
        ? `: ${timeline.package.fix_first_available.version}`
        : ''}
    </Row>
  </>
);

/** Shown only for a finding that was resolved and then returned. */
const EpisodeRows: React.FC<{ timeline: Timeline }> = ({ timeline }) =>
  timeline.episode !== null && timeline.episode > 1 ? (
    <>
      <Row label={`Current episode (${timeline.episode}) began`}>
        <Moment moment={timeline.episode_detail.started} />
        {' '}(the finding was resolved and returned)
      </Row>
      <Row label="Fix first observed in this episode">
        <Moment moment={timeline.episode_detail.fix_first_available} />
      </Row>
    </>
  ) : null;

const FindingTimelineSection: React.FC<{ timeline: Timeline }> = ({ timeline }) => (
  <section aria-label="Timeline">
    <h4 className="mb-1 font-medium text-content">Observed by Praxis</h4>
    <dl>
      <Row label="First detected on this host and CVE">
        <Moment moment={timeline.first_detected} />
      </Row>
      <Row label="This package and architecture first detected">
        <Moment moment={timeline.package.first_detected} />
      </Row>
      <FixRows timeline={timeline} />
      <EpisodeRows timeline={timeline} />
    </dl>
    <p className="text-content-subtle">
      Both times are when Praxis observed them from this host&apos;s own inventory and
      configured repositories, not the vendor&apos;s publication date.
    </p>
  </section>
);

export default FindingTimelineSection;
