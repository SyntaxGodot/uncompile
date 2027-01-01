use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTask {
    pub id: String,
    pub dependencies: Vec<String>,
    /// Higher values represent higher priority.
    pub priority: u32,
    pub required: bool,
}

impl ScheduledTask {
    pub fn new(
        id: impl Into<String>,
        dependencies: Vec<String>,
        priority: u32,
        required: bool,
    ) -> Self {
        Self {
            id: id.into(),
            dependencies,
            priority,
            required,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskState {
    Pending,
    Running,
    Completed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchedulerError {
    #[error("task identifier cannot be empty")]
    EmptyTaskId,

    #[error("task already exists: {0}")]
    DuplicateTask(String),

    #[error("task cannot depend on itself: {0}")]
    SelfDependency(String),

    #[error("dependency does not exist: {0}")]
    MissingDependency(String),

    #[error("dependency graph contains a cycle")]
    DependencyCycle,

    #[error("task does not exist: {0}")]
    TaskNotFound(String),

    #[error("invalid state transition for task {0}")]
    InvalidTransition(String),

    #[error("task dependencies are not completed: {0}")]
    DependenciesNotCompleted(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisScheduler {
    tasks: Vec<ScheduledTask>,
    states: HashMap<String, TaskState>,
}

impl Default for AnalysisScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl AnalysisScheduler {
    pub fn new() -> Self {
        Self {
            tasks: Vec::new(),
            states: HashMap::new(),
        }
    }

    pub fn add_task(&mut self, task: ScheduledTask) -> Result<(), SchedulerError> {
        if task.id.trim().is_empty() {
            return Err(SchedulerError::EmptyTaskId);
        }

        if self.states.contains_key(&task.id) {
            return Err(SchedulerError::DuplicateTask(task.id));
        }

        if task.dependencies.iter().any(|dep| dep == &task.id) {
            return Err(SchedulerError::SelfDependency(task.id));
        }

        let mut unique = HashSet::new();
        if task.dependencies.iter().any(|dep| !unique.insert(dep)) {
            return Err(SchedulerError::InvalidTransition(
                "duplicate dependency".to_string(),
            ));
        }

        self.states.insert(task.id.clone(), TaskState::Pending);
        self.tasks.push(task);
        Ok(())
    }

    /// Checks that every dependency exists and that the graph is acyclic.
    pub fn validate_graph(&self) -> Result<(), SchedulerError> {
        let mut indegree: HashMap<&str, usize> = self
            .tasks
            .iter()
            .map(|task| (task.id.as_str(), 0))
            .collect();

        let mut dependents: HashMap<&str, Vec<&str>> = HashMap::new();

        for task in &self.tasks {
            for dependency in &task.dependencies {
                if !indegree.contains_key(dependency.as_str()) {
                    return Err(SchedulerError::MissingDependency(
                        dependency.clone(),
                    ));
                }

                *indegree.get_mut(task.id.as_str()).expect("task exists") += 1;
                dependents
                    .entry(dependency.as_str())
                    .or_default()
                    .push(task.id.as_str());
            }
        }

        let mut ready: Vec<&str> = indegree
            .iter()
            .filter_map(|(id, degree)| (*degree == 0).then_some(*id))
            .collect();

        let mut visited = 0;

        while let Some(id) = ready.pop() {
            visited += 1;

            if let Some(children) = dependents.get(id) {
                for child in children {
                    let degree = indegree.get_mut(child).expect("child exists");
                    *degree -= 1;

                    if *degree == 0 {
                        ready.push(child);
                    }
                }
            }
        }

        if visited != self.tasks.len() {
            return Err(SchedulerError::DependencyCycle);
        }

        Ok(())
    }

    /// Returns pending tasks whose dependencies have all completed.
    pub fn ready_tasks(&self) -> Vec<&ScheduledTask> {
        let mut ready: Vec<&ScheduledTask> = self
            .tasks
            .iter()
            .filter(|task| {
                self.states.get(&task.id) == Some(&TaskState::Pending)
                    && task.dependencies.iter().all(|dependency| {
                        self.states.get(dependency) == Some(&TaskState::Completed)
                    })
            })
            .collect();

        ready.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.id.cmp(&b.id))
        });

        ready
    }

    pub fn next_ready(&self) -> Option<&ScheduledTask> {
        self.ready_tasks().into_iter().next()
    }

    pub fn start_task(&mut self, id: &str) -> Result<(), SchedulerError> {
        let task = self
            .tasks
            .iter()
            .find(|task| task.id == id)
            .ok_or_else(|| SchedulerError::TaskNotFound(id.to_string()))?;

        if self.states.get(id) != Some(&TaskState::Pending) {
            return Err(SchedulerError::InvalidTransition(id.to_string()));
        }

        if !task.dependencies.iter().all(|dependency| {
            self.states.get(dependency) == Some(&TaskState::Completed)
        }) {
            return Err(SchedulerError::DependenciesNotCompleted(
                id.to_string(),
            ));
        }

        self.states.insert(id.to_string(), TaskState::Running);
        Ok(())
    }

    pub fn complete_task(&mut self, id: &str) -> Result<(), SchedulerError> {
        self.transition_running(id, TaskState::Completed)
    }

    pub fn fail_task(&mut self, id: &str) -> Result<(), SchedulerError> {
        self.transition_running(id, TaskState::Failed)
    }

    pub fn skip_task(&mut self, id: &str) -> Result<(), SchedulerError> {
        self.transition_pending(id, TaskState::Skipped)
    }

    fn transition_running(
        &mut self,
        id: &str,
        next: TaskState,
    ) -> Result<(), SchedulerError> {
        self.require_state(id, TaskState::Running)?;
        self.states.insert(id.to_string(), next);
        Ok(())
    }

    fn transition_pending(
        &mut self,
        id: &str,
        next: TaskState,
    ) -> Result<(), SchedulerError> {
        self.require_state(id, TaskState::Pending)?;
        self.states.insert(id.to_string(), next);
        Ok(())
    }

    fn require_state(
        &self,
        id: &str,
        expected: TaskState,
    ) -> Result<(), SchedulerError> {
        if !self.states.contains_key(id) {
            return Err(SchedulerError::TaskNotFound(id.to_string()));
        }

        if self.states.get(id) != Some(&expected) {
            return Err(SchedulerError::InvalidTransition(id.to_string()));
        }

        Ok(())
    }

    pub fn state(&self, id: &str) -> Option<TaskState> {
        self.states.get(id).copied()
    }

    pub fn task(&self, id: &str) -> Option<&ScheduledTask> {
        self.tasks.iter().find(|task| task.id == id)
    }

    pub fn tasks(&self) -> &[ScheduledTask] {
        &self.tasks
    }

    pub fn is_finished(&self) -> bool {
        self.states.values().all(|state| {
            matches!(state, TaskState::Completed | TaskState::Failed | TaskState::Skipped)
        })
    }

    pub fn has_failed_required(&self) -> bool {
        self.tasks.iter().any(|task| {
            task.required && self.states.get(&task.id) == Some(&TaskState::Failed)
        })
    }

    pub fn blocked_tasks(&self) -> Vec<&ScheduledTask> {
        self.tasks
            .iter()
            .filter(|task| {
                self.states.get(&task.id) == Some(&TaskState::Pending)
                    && task.dependencies.iter().any(|dependency| {
                        matches!(
                            self.states.get(dependency),
                            Some(TaskState::Failed | TaskState::Skipped)
                        )
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(id: &str, dependencies: &[&str], priority: u32) -> ScheduledTask {
        ScheduledTask::new(
            id,
            dependencies.iter().map(|value| value.to_string()).collect(),
            priority,
            true,
        )
    }

    #[test]
    fn adds_and_validates_task() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 10)).unwrap();

        assert!(scheduler.validate_graph().is_ok());
        assert_eq!(scheduler.state("parse"), Some(TaskState::Pending));
    }

    #[test]
    fn rejects_duplicate_task() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 1)).unwrap();

        assert_eq!(
            scheduler.add_task(task("parse", &[], 1)),
            Err(SchedulerError::DuplicateTask("parse".to_string()))
        );
    }

    #[test]
    fn detects_missing_dependency() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("analysis", &["parse"], 1)).unwrap();

        assert_eq!(
            scheduler.validate_graph(),
            Err(SchedulerError::MissingDependency("parse".to_string()))
        );
    }

    #[test]
    fn detects_dependency_cycle() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("a", &["b"], 1)).unwrap();
        scheduler.add_task(task("b", &["a"], 1)).unwrap();

        assert_eq!(
            scheduler.validate_graph(),
            Err(SchedulerError::DependencyCycle)
        );
    }

    #[test]
    fn dependency_must_complete_before_task_is_ready() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 1)).unwrap();
        scheduler.add_task(task("analyze", &["parse"], 1)).unwrap();

        assert_eq!(scheduler.ready_tasks().len(), 1);
        assert_eq!(scheduler.ready_tasks()[0].id, "parse");

        scheduler.start_task("parse").unwrap();
        scheduler.complete_task("parse").unwrap();

        assert_eq!(scheduler.ready_tasks()[0].id, "analyze");
    }

    #[test]
    fn higher_priority_task_is_selected_first() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("strings", &[], 5)).unwrap();
        scheduler.add_task(task("headers", &[], 20)).unwrap();

        assert_eq!(scheduler.next_ready().unwrap().id, "headers");
    }

    #[test]
    fn cannot_complete_pending_task() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 1)).unwrap();

        assert_eq!(
            scheduler.complete_task("parse"),
            Err(SchedulerError::InvalidTransition("parse".to_string()))
        );
    }

    #[test]
    fn failed_dependency_blocks_dependent_task() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 1)).unwrap();
        scheduler.add_task(task("analyze", &["parse"], 1)).unwrap();

        scheduler.start_task("parse").unwrap();
        scheduler.fail_task("parse").unwrap();

        assert!(scheduler.ready_tasks().is_empty());
        assert_eq!(scheduler.blocked_tasks().len(), 1);
    }

    #[test]
    fn reports_failed_required_task() {
        let mut scheduler = AnalysisScheduler::new();
        scheduler.add_task(task("parse", &[], 1)).unwrap();

        scheduler.start_task("parse").unwrap();
        scheduler.fail_task("parse").unwrap();

        assert!(scheduler.has_failed_required());
        assert!(scheduler.is_finished());
    }

    #[test]
    fn rejects_self_dependency() {
        let mut scheduler = AnalysisScheduler::new();

        assert_eq!(
            scheduler.add_task(task("parse", &["parse"], 1)),
            Err(SchedulerError::SelfDependency("parse".to_string()))
        );
    }
}
