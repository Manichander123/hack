import os
from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task

# Import your custom tools
from .tools import (
    read_security_logs,
    analyze_log_anomalies,
    check_threat_database,
    get_all_threat_intelligence
)

@CrewBase
class Cyberguard:
    """Cyberguard - PRODUCTION READY 2026"""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'

    # Use the flagship Llama 3.3 model
    MODEL_NAME = "groq/llama-3.3-70b-versatile"

    @agent
    def sentry_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['sentry_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False,
            tools=[read_security_logs, analyze_log_anomalies],
            # FORCE JSON FORMATTING to stop crashes
            system_template="""You are a strict JSON-speaking agent. 
            When using tools, you must output valid JSON. 
            Do NOT use XML tags like <function>. 
            Do NOT add commentary outside the JSON block."""
        )

    @agent
    def hunter_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['hunter_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False,
            tools=[check_threat_database, get_all_threat_intelligence]
        )

    @agent
    def detective_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['detective_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False
        )

    @agent
    def judge_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['judge_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False
        )

    @agent
    def medic_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['medic_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False
        )

    @agent
    def scribe_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['scribe_agent'],
            llm=self.MODEL_NAME,
            verbose=True,
            allow_delegation=False
        )

    # --- TASKS ---
    @task
    def sentry_task(self) -> Task:
        return Task(config=self.tasks_config['sentry_task'])

    @task
    def hunter_task(self) -> Task:
        return Task(config=self.tasks_config['hunter_task'])

    @task
    def detective_task(self) -> Task:
        return Task(config=self.tasks_config['detective_task'])

    @task
    def judge_task(self) -> Task:
        return Task(config=self.tasks_config['judge_task'])

    @task
    def medic_task(self) -> Task:
        return Task(config=self.tasks_config['medic_task'])

    @task
    def scribe_task(self) -> Task:
        return Task(
            config=self.tasks_config['scribe_task'],
            output_file='incident_report.md'
        )

    # --- CREW ---
    @crew
    def crew(self) -> Crew:
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=True,
            max_rpm=30,
            cache=False,
            memory=False,
            allow_delegation=False
        )