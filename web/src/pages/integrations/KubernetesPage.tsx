import React from 'react';
import { HowtoPage } from './HowtoPage';

export const KubernetesPage: React.FC = () => (
    <HowtoPage
        title="Kubernetes"
        summary="Keep native Kubernetes Secrets in step with Keyorix."
        description={
            'The Keyorix operator keeps normal Kubernetes Secrets up to date: you write a KeyorixSecret object that names project/environment/name references, and your pods use the resulting Secret as usual. ' +
            'It runs in your cluster and calls this server over HTTPS with a machine token that has project_viewer on the project, so this server needs no setting and no restart. ' +
            'When a value changes in Keyorix, the Kubernetes Secret follows within the refresh interval.'
        }
        howtoFile="howto-enable-k8s-operator.md"
        howtoLabel="Enable the Kubernetes operator"
    />
);
