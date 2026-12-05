/** What the vendor's release data says about the package. */
import React from 'react';
import { Badge } from '@/components/ui';
import {
  BACKPORT_LABELS,
  type HostAdvisoryEvidence,
  VENDOR_STATE_LABELS,
  VENDOR_STATE_TONE,
} from '@/services/patchAdvisoryService';
import { Aside, Field, Mono, ObservedAt, Section } from './AdvisoryEvidenceParts';

type Vendor = NonNullable<HostAdvisoryEvidence['vendor']>;

const VendorStatement: React.FC<{ vendor: Vendor }> = ({ vendor }) => (
  <>
    <Field label="Release">
      {vendor.distro_id} {vendor.release}
      <Aside>
        {vendor.release_exact
          ? 'Exact release match'
          : 'Matched the latest stream for this distro'}
      </Aside>
    </Field>
    <Field label="Vendor state">
      <Badge variant={VENDOR_STATE_TONE[vendor.state]}>
        {VENDOR_STATE_LABELS[vendor.state]}
      </Badge>
      {vendor.superseded && (
        <Badge variant="warning" className="ml-2">
          Superseded
        </Badge>
      )}
    </Field>
    <Field label="Fixed version">
      {vendor.fixed_version ? (
        <Mono>{vendor.fixed_version}</Mono>
      ) : (
        <span className="text-content-muted">
          No fix published by the vendor
        </span>
      )}
      {vendor.backport && (
        <Badge variant="info" className="ml-2">
          {BACKPORT_LABELS[vendor.backport]}
        </Badge>
      )}
    </Field>
  </>
);

const VendorPackage: React.FC<{ vendor: Vendor }> = ({ vendor }) => (
  <Field label="Package">
    <Mono>{vendor.package_name}</Mono>
    {vendor.package_kind === 'source' && <Aside>Source package</Aside>}
    {vendor.arch ? <Aside>{vendor.arch}</Aside> : null}
    {vendor.module ? <Aside>Module {vendor.module}</Aside> : null}
  </Field>
);

const VendorSource: React.FC<{ vendor: Vendor; revision: string | null }> = ({
  vendor,
  revision,
}) => (
  <>
    <Field label="Advisory">
      <Mono>{vendor.source_advisory_id}</Mono>
      {revision && <Aside>revision {revision}</Aside>}
    </Field>
    <ObservedAt value={vendor.observed_at} />
    {vendor.publisher && (
      <Field label="Publisher">{vendor.publisher}</Field>
    )}
    {vendor.urgency && (
      <Field label="Urgency">{vendor.urgency}</Field>
    )}
  </>
);

const AdvisoryVendorEvidence: React.FC<{
  vendor: HostAdvisoryEvidence['vendor'];
  revision: string | null;
}> = ({ vendor, revision }) => (
  <Section title="Vendor release" testId="evidence-vendor">
    {vendor ? (
      <>
        <VendorStatement vendor={vendor} />
        <VendorPackage vendor={vendor} />
        <VendorSource vendor={vendor} revision={revision} />
      </>
    ) : (
      <p className="text-content-muted">
        No vendor release data matched this host.
      </p>
    )}
  </Section>
);

export default AdvisoryVendorEvidence;
