import { DataSourcePluginOptionsEditorProps } from '@grafana/data';
import { Field, Input, SecretInput } from '@grafana/ui';
import React from 'react';
import type { Options, Secrets } from './types';

export function ConfigEditor({ options, onOptionsChange }: DataSourcePluginOptionsEditorProps<Options, Secrets>) {
  const set = options.secureJsonFields?.httpHeaderValue1 ?? false;
  return (
    <>
      <Field label="Address" description="As the Grafana server sees it, not your browser. For example http://loglens:9464">
        <Input
          id="loglens-url"
          width={50}
          placeholder="http://localhost:9464"
          value={options.url}
          onChange={(e) => onOptionsChange({ ...options, access: 'proxy', url: e.currentTarget.value.trim().replace(/\/+$/, '') })}
        />
      </Field>
      <Field label="Token" description="LOGLENS_TOKEN of the server. Grafana keeps it encrypted, and it never reaches the browser again.">
        <SecretInput
          id="loglens-token"
          width={50}
          isConfigured={set}
          value={(options.secureJsonData?.httpHeaderValue1 ?? '').replace(/^Bearer /, '')}
          onReset={() =>
            onOptionsChange({
              ...options,
              secureJsonFields: { ...options.secureJsonFields, httpHeaderValue1: false },
              secureJsonData: { httpHeaderValue1: '' },
            })
          }
          onChange={(e) => {
            const token = e.currentTarget.value.trim();
            onOptionsChange({
              ...options,
              jsonData: { ...options.jsonData, httpHeaderName1: 'Authorization' },
              secureJsonData: { httpHeaderValue1: token ? `Bearer ${token}` : '' },
            });
          }}
        />
      </Field>
    </>
  );
}
